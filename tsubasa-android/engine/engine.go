package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/news"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/version"
)

// Protector 由 Android VpnService 实现，保护引擎出站 socket 不进入 VPN 路由环路。
type Protector interface {
	Protect(fd int64) bool
}

// Events 由 Android 侧实现，用于接收引擎运行日志和连接状态变更。
type Events interface {
	OnLog(line string)
	OnState(state string)
}

// SupportsCap312 明确引用并声明对 Tsubasa Cap312 协议能力的支持。
func SupportsCap312() bool {
	return crypto.Cap312 != 0
}

// v313Caps 汇总 Tsubasa v313.05 新增的核心能力位（1-RTT 浏览器 Hello、休眠保活、
// 数据报直通隧道包、TCP 分段兼容及精准探测回报）。
const v313Caps = crypto.CapTwoKeys | crypto.CapWaits | crypto.CapDatagramPacket | crypto.CapAnyCut | crypto.CapProbed

// SupportsV313Caps 校验当前编译的核心依赖是否完整宣告 v313.05 能力位。
func SupportsV313Caps() bool {
	return crypto.Capabilities&v313Caps == v313Caps
}

// VersionSummary 返回带核心版本、Cap312 及 v313.05 能力标记的版本描述。
func VersionSummary() string {
	return fmt.Sprintf("tsubasa-android v1.%s (Cap312=%v Cap313=%v; %s)",
		EngineVersion, SupportsCap312(), SupportsV313Caps(), version.String("tsubasa-android"))
}

// globalManager 管理单进程内引擎运行生命周期，保证 Start -> Stop -> Start 可安全重复执行。
type globalManager struct {
	mu     sync.Mutex
	active *runHandle
}

type runHandle struct {
	cancel context.CancelFunc
	done   chan struct{}
}

var manager globalManager

// Start 接管 Android 传入的 tunFd 并阻塞运行 Tsubasa 隧道，直到 Stop() 被调用或发生致命错误。
func Start(configJSON string, tunFd int64, protector Protector, events Events) error {
	emitter := newEventEmitter(events)
	parsed, err := ParseConfig(configJSON)
	if err != nil {
		// 先向 Android 日志侧输出脱敏后的具体配置错误，避免仅看到泛化的 RuntimeException。
		emitter.log(fmt.Sprintf("error: invalid config: %s", sanitizeErrorText(err)))
		// 即使配置解析失败，也要关闭已移交所有权的 tunFd，避免 fd 泄漏。
		if tunFd >= 0 {
			if dev, ferr := newFDPacketIO(int(tunFd)); ferr == nil {
				_ = dev.Close()
			}
		}
		return err
	}
	dev, err := newFDPacketIO(int(tunFd))
	if err != nil {
		emitter.log(fmt.Sprintf("error: open tun fd failed: %s", sanitizeErrorText(err)))
		return err
	}
	return RunWithPacketIO(parsed, dev, protector, events)
}

// Stop 停止当前运行中的引擎并等待全部资源（socket、goroutine、tunFd）完全回收后返回。
func Stop() {
	manager.mu.Lock()
	h := manager.active
	manager.mu.Unlock()
	if h == nil {
		return
	}
	h.cancel()
	<-h.done
}

// RunWithPacketIO 使用指定的 PacketIO 运行引擎（生产由 Start 传入 fdPacketIO，单测可传入内存 PacketIO）。
func RunWithPacketIO(parsed *ParsedConfig, rawDev relay.PacketIO, protector Protector, events Events) error {
	if parsed == nil {
		return errors.New("tsubasa engine: parsed config is nil")
	}
	if rawDev == nil {
		return errors.New("tsubasa engine: PacketIO is nil")
	}

	// 若之前已有残留实例，先等待其完全退出，确保切换节点时无并发冲突或资源泄漏。
	Stop()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	handle := &runHandle{cancel: cancel, done: done}

	manager.mu.Lock()
	// 极少数竞态下若另有并发 Start，再次等待其结束。
	prev := manager.active
	manager.active = handle
	manager.mu.Unlock()
	if prev != nil {
		prev.cancel()
		<-prev.done
	}

	emitter := newEventEmitter(events)
	defer func() {
		cancel()
		_ = rawDev.Close()
		emitter.state("stopped")
		manager.mu.Lock()
		if manager.active == handle {
			manager.active = nil
		}
		manager.mu.Unlock()
		close(done)
	}()

	emitter.state("connecting")
	logger := log.New(&lineWriter{emit: emitter.log}, "", 0)
	logger.Printf("%s starting (transport=%s paths=%d fec=%v harq=%v obfs=%v obfsPrefix=%q look=%q twoKeys=%v streamsTcp=%v streamsUdp=%v)",
		VersionSummary(), parsed.Transport, parsed.Paths, parsed.FEC, parsed.HARQ, parsed.Obfs, parsed.ObfsPrefix, parsed.Look, parsed.TwoKeys, parsed.StreamsTCP, parsed.StreamsUDP)

	// 若用户在非回环 UDP 上显式配置了过时的 obfsPrefix="tls"，输出官方反指纹提醒。
	if len(parsed.Servers) > 0 {
		if warn := relay.PrefixWarning(parsed.Transport, parsed.Obfs, parsed.ObfsPrefix, parsed.Look, parsed.Servers[0].String()); warn != "" {
			logger.Printf("%s", warn)
		}
	}

	// 构建 relay.Config（含 Argon2id PSK 派生与 v313.05 参数校验）。
	relayCfg, err := parsed.BuildRelayConfig(nil)
	if err != nil {
		logger.Printf("error: invalid relay config: %v", err)
		return err
	}
	// PSK 派生后主动归还多余堆内存，降低 Android VPN 进程常驻内存压力。
	debug.FreeOSMemory()

	relayCfg.Logger = logger
	relayCfg.Calib.Logger = logger
	relayCfg.News = &news.News{}

	if protector != nil {
		relayCfg.Control = func(_, _ string, rawConn syscall.RawConn) error {
			var protectErr error
			ctrlErr := rawConn.Control(func(fd uintptr) {
				if !protector.Protect(int64(fd)) {
					protectErr = fmt.Errorf("protect socket fd %d failed", fd)
				}
			})
			if ctrlErr != nil {
				logger.Printf("error: socket control failed: %v", ctrlErr)
				return ctrlErr
			}
			if protectErr != nil {
				logger.Printf("error: %v", protectErr)
				return protectErr
			}
			return nil
		}
	}

	var own4, own6 netip.Prefix
	if parsed.TunV4.IsValid() {
		own4 = parsed.TunV4.Masked()
	}
	if parsed.CarryIPv6 && parsed.TunV6.IsValid() {
		own6 = parsed.TunV6.Masked()
	}

	router := newStreamRouter(nil, parsed.StreamsTCP, parsed.StreamsUDP, own4, own6)
	bridge := newTunBridge(rawDev, router, parsed.BlockIPv6, parsed.CarryIPv6)

	var ns *netstackEngine
	if parsed.StreamsTCP || parsed.StreamsUDP {
		ns, err = newNetstackEngine(uint32(parsed.TunMTU), router, bridge.WriteToApps)
		if err != nil {
			logger.Printf("error: init gvisor netstack failed: %v", err)
			return err
		}
		router.setEngine(ns)
		go ns.Run(ctx)
		defer ns.Close()
	}

	targets := buildHopTargets(parsed.Servers, parsed.PortRange, parsed.PortHopSeconds, nil)
	if parsed.PortRange.Valid() && parsed.PortHopSeconds >= 5 && len(targets) > 1 {
		logger.Printf("port hop enabled: range=%s interval=%ds targets=%d", parsed.PortRange.String(), parsed.PortHopSeconds, len(targets))
	} else if parsed.PortRange.Valid() {
		logger.Printf("port range configured (%s) with portHopSeconds=0; native v313.05 port exploration active", parsed.PortRange.String())
	}

	var client *relay.Client
	relayCfg.OnSession = func(server string, streams bool) {
		mode := "PACKET MODE"
		if streams {
			if client != nil && client.DatagramsAvailable() {
				mode = "the exit takes streams + datagrams (Cap312)"
			} else {
				mode = "the exit takes streams (Cap312)"
			}
		}
		logger.Printf("tunnel established: %s (%s)", mode, server)
		emitter.state("connected")
	}

	client = relay.NewPacketClient(bridge, targets, relayCfg, parsed.Keepalive)
	router.setClient(client)

	if err := client.Start(ctx); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		logger.Printf("error: tunnel handshake failed: %v", err)
		return err
	}
	emitter.state("connected")

	var bg sync.WaitGroup
	if parsed.PortRange.Valid() && parsed.PortHopSeconds >= 5 && client.ServerCount() > 1 {
		bg.Add(1)
		go func() {
			defer bg.Done()
			runPortHopLoop(ctx, client, targets, time.Duration(parsed.PortHopSeconds)*time.Second, logger.Printf)
		}()
	}

	// 等待外部 Stop() 取消，或底层 relay.Client 异常退出。
	clientDone := make(chan struct{})
	go func() {
		client.Wait()
		close(clientDone)
	}()

	select {
	case <-ctx.Done():
	case <-clientDone:
		cancel()
	}

	// 唤醒 TUN 阻塞读并等待客户端、后台协程以及 gVisor 协议栈全部安全退出。
	bridge.WakeRead()
	<-clientDone
	bg.Wait()
	return nil
}

// eventEmitter 串行化状态与日志回调，并避免重复发送相同状态。
type eventEmitter struct {
	events    Events
	mu        sync.Mutex
	lastState string
}

func newEventEmitter(events Events) *eventEmitter {
	return &eventEmitter{events: events}
}

func (e *eventEmitter) log(line string) {
	if e.events == nil {
		return
	}
	clean := sanitizeUTF8(strings.TrimRight(line, "\r\n"))
	if clean == "" {
		return
	}
	e.events.OnLog(clean)
}

func (e *eventEmitter) state(st string) {
	if e.events == nil {
		return
	}
	e.mu.Lock()
	if e.lastState == st {
		e.mu.Unlock()
		return
	}
	e.lastState = st
	e.mu.Unlock()
	e.events.OnState(st)
}

// lineWriter 将标准 log.Logger 的输出按行切分后逐行发送到 Events.OnLog。
type lineWriter struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	emit func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		data := w.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := string(data[:idx])
		w.buf.Next(idx + 1)
		if w.emit != nil {
			w.emit(line)
		}
	}
	return len(p), nil
}

// sanitizeUTF8 过滤非法 UTF-8 序列及 NUL 字节，确保传给 JNI NewStringUTF 绝不触发 CheckJNI 崩溃。
func sanitizeUTF8(s string) string {
	s = strings.ToValidUTF8(s, "?")
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	return s
}

// sanitizeErrorText 清洗配置或 fd 初始化阶段的错误信息，压缩换行并截断超长输出。
func sanitizeErrorText(err error) string {
	if err == nil {
		return ""
	}
	text := sanitizeUTF8(err.Error())
	text = strings.ReplaceAll(text, "\r", " ")
	text = strings.ReplaceAll(text, "\n", " ")
	text = strings.TrimSpace(text)
	if len(text) > 256 {
		text = text[:256] + "..."
	}
	return text
}
