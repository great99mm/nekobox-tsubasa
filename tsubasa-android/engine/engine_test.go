package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
)

func TestParseConfigDefaultsAndV313Fields(t *testing.T) {
	raw := `{
		"name": "tokyo-1",
		"servers": ["203.0.113.10:15300"],
		"password": "test-password",
		"obfs": true,
		"obfsPrefix": "tls",
		"look": "quic",
		"sni": "www.example.com",
		"hello": "browser",
		"also": "203.0.113.11,[2001:db8::1]:15301",
		"portRange": "30000-30010",
		"portHopSeconds": 3
	}`
	parsed, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	if !parsed.FEC || !parsed.HARQ || !parsed.Calibrate || !parsed.PMTU || !parsed.Reorder {
		t.Fatalf("expected default booleans true, got fec=%v harq=%v cal=%v pmtu=%v reorder=%v",
			parsed.FEC, parsed.HARQ, parsed.Calibrate, parsed.PMTU, parsed.Reorder)
	}
	if !parsed.StreamsTCP || !parsed.StreamsUDP {
		t.Fatalf("expected streamsTcp/streamsUdp default true, got tcp=%v udp=%v", parsed.StreamsTCP, parsed.StreamsUDP)
	}
	// look="quic" 必须自动关闭 obfs 并且默认开启 rests。
	if parsed.Obfs {
		t.Fatalf("expected obfs automatically disabled when look=quic")
	}
	if parsed.ObfsPrefix != "" {
		t.Fatalf("expected obfsPrefix cleared when look=quic, got %q", parsed.ObfsPrefix)
	}
	if !parsed.Rests {
		t.Fatalf("expected rests default true when look=quic")
	}
	if parsed.SNI != "www.example.com" {
		t.Fatalf("unexpected sni: %q", parsed.SNI)
	}
	if parsed.Hello != "browser" || !parsed.TwoKeys {
		t.Fatalf("expected hello=browser and twoKeys=true, got hello=%q twoKeys=%v", parsed.Hello, parsed.TwoKeys)
	}
	if len(parsed.Also) != 2 || parsed.Also[0] != netip.MustParseAddrPort("203.0.113.11:0") || parsed.Also[1] != netip.MustParseAddrPort("[2001:db8::1]:15301") {
		t.Fatalf("unexpected also: %v", parsed.Also)
	}
	if parsed.PortRange != (PortRange{First: 30000, Last: 30010}) {
		t.Fatalf("unexpected portRange: %+v", parsed.PortRange)
	}
	if parsed.PortHopSeconds != 5 {
		t.Fatalf("expected portHopSeconds clamped to 5, got %d", parsed.PortHopSeconds)
	}

	// 验证最终 relay.Config 能够通过 v313.05 Validate() 并正确接入 TwoKeys / Hellos。
	psk := make([]byte, crypto.PSKSize)
	relayCfg, err := parsed.BuildRelayConfig(psk)
	if err != nil {
		t.Fatalf("BuildRelayConfig failed: %v", err)
	}
	if relayCfg.Look != "quic" || relayCfg.LookName != "www.example.com" || relayCfg.Obfs || !relayCfg.Rests {
		t.Fatalf("unexpected relayCfg look settings: look=%q name=%q obfs=%v rests=%v",
			relayCfg.Look, relayCfg.LookName, relayCfg.Obfs, relayCfg.Rests)
	}
	if !relayCfg.TwoKeys || relayCfg.Hellos == nil {
		t.Fatalf("expected TwoKeys=true and shared Hellos set, got twoKeys=%v hellos=%v", relayCfg.TwoKeys, relayCfg.Hellos)
	}
}

func TestParseConfigObfsPrefixAndHelloCompat(t *testing.T) {
	// 未显式指定 obfsPrefix 时保持 ""，让 v313.05 UDP 使用 ModePlain（无 17 03 03 头）。
	parsedDefault, err := ParseConfig(`{"servers":["127.0.0.1:15300"],"password":"pw","obfs":true,"hello":"future-mode"}`)
	if err != nil {
		t.Fatalf("ParseConfig default obfsPrefix failed: %v", err)
	}
	if parsedDefault.ObfsPrefix != "" {
		t.Fatalf("expected empty obfsPrefix by default, got %q", parsedDefault.ObfsPrefix)
	}
	if parsedDefault.Hello != "future-mode" || parsedDefault.TwoKeys {
		t.Fatalf("expected unknown hello tolerated with twoKeys=false, got hello=%q twoKeys=%v", parsedDefault.Hello, parsedDefault.TwoKeys)
	}

	// 旧配置显式传入 obfsPrefix="tls" 保持向后兼容不报错。
	parsedTLS, err := ParseConfig(`{"servers":["127.0.0.1:15300"],"password":"pw","obfs":true,"obfsPrefix":"tls"}`)
	if err != nil {
		t.Fatalf("ParseConfig legacy tls obfsPrefix failed: %v", err)
	}
	if parsedTLS.ObfsPrefix != "tls" {
		t.Fatalf("expected obfsPrefix=tls preserved, got %q", parsedTLS.ObfsPrefix)
	}
	if _, err := parsedTLS.BuildRelayConfig(make([]byte, crypto.PSKSize)); err != nil {
		t.Fatalf("BuildRelayConfig legacy tls obfsPrefix failed: %v", err)
	}
}

func TestV313CapabilitiesAndStartErrorLogging(t *testing.T) {
	if !SupportsCap312() {
		t.Fatalf("expected SupportsCap312() == true")
	}
	if !SupportsV313Caps() {
		t.Fatalf("expected SupportsV313Caps() == true")
	}
	summary := VersionSummary()
	if !strings.Contains(summary, "313.05") || !strings.Contains(summary, "Cap312=true") || !strings.Contains(summary, "Cap313=true") {
		t.Fatalf("unexpected VersionSummary: %q", summary)
	}

	// 验证 Start() 在配置解析失败时会先通过 Events.OnLog 输出错误详情。
	ev1 := newRecordingEvents()
	if err := Start(`{"servers":["127.0.0.1:15300"],"password":"pw","look":"quic"}`, -1, nil, ev1); err == nil {
		t.Fatalf("expected Start error for missing sni")
	}
	ev1.mu.Lock()
	logs1 := strings.Join(ev1.logs, "\n")
	ev1.mu.Unlock()
	if !strings.Contains(logs1, "error: invalid config:") || !strings.Contains(logs1, "requires sni") {
		t.Fatalf("expected detailed config error logged via OnLog, got:\n%s", logs1)
	}

	// 验证 Start() 在 tunFd 非法时会先通过 Events.OnLog 输出错误详情。
	ev2 := newRecordingEvents()
	if err := Start(`{"servers":["127.0.0.1:15300"],"password":"pw"}`, -1, nil, ev2); err == nil {
		t.Fatalf("expected Start error for negative tunFd")
	}
	ev2.mu.Lock()
	logs2 := strings.Join(ev2.logs, "\n")
	ev2.mu.Unlock()
	if !strings.Contains(logs2, "error: open tun fd failed:") {
		t.Fatalf("expected tun fd error logged via OnLog, got:\n%s", logs2)
	}
}

func TestParseConfigErrors(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "quic look missing sni",
			raw:  `{"servers":["127.0.0.1:15300"],"password":"pw","look":"quic"}`,
		},
		{
			name: "invalid port range",
			raw:  `{"servers":["127.0.0.1:15300"],"password":"pw","portRange":"15300-15300"}`,
		},
		{
			name: "invalid also entry",
			raw:  `{"servers":["127.0.0.1:15300"],"password":"pw","also":"not-an-ip"}`,
		},
		{
			name: "empty password",
			raw:  `{"servers":["127.0.0.1:15300"]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseConfig(tc.raw); err == nil {
				t.Fatalf("expected error for case %q, got nil", tc.name)
			}
		})
	}
}

func TestBuildHopTargetsAndLoop(t *testing.T) {
	base := []*net.UDPAddr{
		{IP: net.IPv4(127, 0, 0, 1), Port: 15300},
		{IP: net.IPv4(127, 0, 0, 2), Port: 15400},
	}

	// portHopSeconds=0 时保持原样，不展开端口。
	same := buildHopTargets(base, PortRange{First: 15300, Last: 15307}, 0, rand.New(rand.NewPCG(1, 2)))
	if len(same) != 2 || same[0].Port != 15300 || same[1].Port != 15400 {
		t.Fatalf("unexpected targets when hop disabled: %v", same)
	}

	// 小范围全部展开，首项保持原始基端口，尾部保留备用服务器。
	small := buildHopTargets(base, PortRange{First: 15300, Last: 15307}, 10, rand.New(rand.NewPCG(1, 2)))
	if len(small) != 9 {
		t.Fatalf("expected 8 range ports + 1 extra server = 9, got %d", len(small))
	}
	if small[0].Port != 15300 {
		t.Fatalf("expected first target to remain primary port 15300, got %d", small[0].Port)
	}

	// 大范围采样上限为 maxPortHopTargets + 额外服务器。
	large := buildHopTargets(base, PortRange{First: 30000, Last: 50000}, 15, rand.New(rand.NewPCG(3, 4)))
	if len(large) != maxPortHopTargets+2 {
		// 主端口 15300 不在 30000-50000 中，所以是 1 主 + 128 采样 + 1 备用 = 130。
		t.Fatalf("expected %d targets for large range, got %d", maxPortHopTargets+2, len(large))
	}
	if large[0].Port != 15300 {
		t.Fatalf("expected primary port first, got %d", large[0].Port)
	}

	// 验证 runPortHopLoop 按间隔切换且遇到单次失败不会退出。
	sw := &fakeSwitcher{count: 3, failIdx: 1}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runPortHopLoop(ctx, sw, small[:3], 15*time.Millisecond, nil)
	}()
	time.Sleep(85 * time.Millisecond)
	cancel()
	<-done

	sw.mu.Lock()
	attempts := len(sw.tried)
	sw.mu.Unlock()
	if attempts < 2 {
		t.Fatalf("expected at least 2 switch attempts, got %d", attempts)
	}
}

type fakeSwitcher struct {
	mu      sync.Mutex
	active  int
	count   int
	failIdx int
	tried   []int
}

func (f *fakeSwitcher) ActiveServer() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active
}

func (f *fakeSwitcher) ServerCount() int { return f.count }

func (f *fakeSwitcher) SwitchTo(i int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tried = append(f.tried, i)
	if i == f.failIdx {
		f.failIdx = -1 // 仅失败一次，测试容错恢复
		return errors.New("simulated transient failure")
	}
	f.active = i
	return nil
}

// memPacketIO 用内存管道模拟 Android TUN 设备，用于端到端回环测试。
type memPacketIO struct {
	in     chan []byte
	out    chan []byte
	wake   chan struct{}
	closed atomic.Bool
}

func newMemPacketIO() *memPacketIO {
	return &memPacketIO{
		in:   make(chan []byte, 256),
		out:  make(chan []byte, 256),
		wake: make(chan struct{}, 1),
	}
}

func (m *memPacketIO) ReadPacket() ([]byte, error) {
	if m.closed.Load() {
		return nil, io.EOF
	}
	select {
	case pkt := <-m.in:
		return pkt, nil
	case <-m.wake:
		if m.closed.Load() {
			return nil, io.EOF
		}
		return nil, relay.ErrNoPacket
	}
}

func (m *memPacketIO) WritePacket(pkt []byte) error {
	if m.closed.Load() {
		return io.EOF
	}
	cp := append([]byte(nil), pkt...)
	select {
	case m.out <- cp:
	default:
	}
	return nil
}

func (m *memPacketIO) WakeRead() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *memPacketIO) Close() error {
	if m.closed.CompareAndSwap(false, true) {
		m.WakeRead()
	}
	return nil
}

type recordingProtector struct {
	count atomic.Int64
}

func (p *recordingProtector) Protect(fd int64) bool {
	if fd < 0 {
		return false
	}
	p.count.Add(1)
	return true
}

type recordingEvents struct {
	mu     sync.Mutex
	logs   []string
	states []string
	upCh   chan struct{}
	upOnce sync.Once
}

func newRecordingEvents() *recordingEvents {
	return &recordingEvents{upCh: make(chan struct{})}
}

func (e *recordingEvents) OnLog(line string) {
	e.mu.Lock()
	e.logs = append(e.logs, line)
	e.mu.Unlock()
}

func (e *recordingEvents) OnState(state string) {
	e.mu.Lock()
	e.states = append(e.states, state)
	e.mu.Unlock()
	if state == "connected" {
		e.upOnce.Do(func() { close(e.upCh) })
	}
}

// buildAppStack 构造一个独立的 gVisor 客户端协议栈，模拟手机应用通过 TUN 发出的真实 TCP/UDP 流量。
func buildAppStack(t *testing.T, tunDev *memPacketIO) (*stack.Stack, func()) {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(256, 1380, "")
	if err := s.CreateNIC(1, ep); err != nil {
		t.Fatalf("create app NIC: %v", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4([4]byte{10, 9, 0, 2}).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("add app addr: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	// 应用协议栈 -> memPacketIO.in（相当于手机应用发包到 TUN）
	go func() {
		defer wg.Done()
		for {
			pkb := ep.ReadContext(ctx)
			if pkb == nil {
				return
			}
			buf := pkb.ToBuffer()
			raw := buf.Flatten()
			buf.Release()
			pkb.DecRef()
			select {
			case tunDev.in <- raw:
			case <-ctx.Done():
				return
			}
		}
	}()
	// memPacketIO.out -> 应用协议栈（相当于引擎写回 TUN 给手机应用）
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case pkt := <-tunDev.out:
				if len(pkt) == 0 || pkt[0]>>4 != 4 {
					continue
				}
				pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: buffer.MakeWithData(pkt),
				})
				ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
				pkb.DecRef()
			}
		}
	}()

	cleanup := func() {
		cancel()
		ep.Close()
		s.Close()
		wg.Wait()
	}
	return s, cleanup
}

// TestEndToEndV313StreamsAndDatagrams 启动真实的本地 tsubasa v313.05 服务端（开启 streams + FEC + obfs），
// 通过模拟手机应用经 TUN -> gVisor -> Cap312/v313 TCP streams & UDP datagrams 完成全链路数据往返，并验证优雅停机与重启。
func TestEndToEndV313StreamsAndDatagrams(t *testing.T) {
	password := "e2e-v313-secret"
	psk := crypto.DerivePSK(password)

	// 启动本地 TCP echo 目标服务（模拟公网 TCP 目标）。
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 启动本地 UDP echo 目标服务（模拟公网 UDP 目标）。
	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(buf[:n], from)
		}
	}()

	// 启动本地 tsubasa v313.05 服务端，开启 Streams + FEC + Obfs，并重写 Dial 指向本地回环 echo 服务。
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen tsubasa server: %v", err)
	}
	defer srvConn.Close()

	srvCfg := relay.Config{
		PSK:     psk,
		Win:     sizing.Window{},
		MaxWire: 1452,
		Policy:  sizing.Auto,
		FEC:     relay.FECConfig{Enabled: true, MaxGen: 16, HARQ: true},
		Obfs:    true,
		Reorder: true,
		Streams: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			switch network {
			case "tcp":
				return d.DialContext(ctx, "tcp", tcpLn.Addr().String())
			case "udp":
				return d.DialContext(ctx, "udp", udpEcho.LocalAddr().String())
			default:
				return nil, errors.New("unsupported network " + network)
			}
		},
	}
	srv := relay.NewServer(srvConn, udpEcho.LocalAddr().(*net.UDPAddr), srvCfg)
	srvCtx, srvCancel := context.WithCancel(context.Background())
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Run(srvCtx)
	}()
	defer func() {
		srvCancel()
		_ = srvConn.Close()
		<-srvDone
	}()

	// 连续跑两轮 Start -> 通信 -> Stop，验证多次重启无崩溃、无阻塞。
	for round := 1; round <= 2; round++ {
		rawCfg := `{
			"name": "local-v313",
			"servers": ["` + srvConn.LocalAddr().String() + `"],
			"password": "` + password + `",
			"fec": true,
			"harq": true,
			"obfs": true,
			"obfsPrefix": "none",
			"paths": 2,
			"calibrate": false,
			"pmtu": false,
			"tunMtu": 1380,
			"tunAddr": "10.9.0.2/24",
			"blockIPv6": true,
			"streamsTcp": true,
			"streamsUdp": true
		}`
		parsed, err := ParseConfig(rawCfg)
		if err != nil {
			t.Fatalf("round %d ParseConfig: %v", round, err)
		}

		tunDev := newMemPacketIO()
		protector := &recordingProtector{}
		events := newRecordingEvents()

		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- RunWithPacketIO(parsed, tunDev, protector, events)
		}()

		select {
		case <-events.upCh:
		case err := <-runErrCh:
			t.Fatalf("round %d engine exited before connected: %v", round, err)
		case <-time.After(10 * time.Second):
			Stop()
			events.mu.Lock()
			logs := strings.Join(events.logs, "\n")
			events.mu.Unlock()
			t.Fatalf("round %d timed out waiting for connected state; logs:\n%s", round, logs)
		}

		if protector.count.Load() == 0 {
			t.Fatalf("round %d expected Protector.Protect to be invoked", round)
		}

		// 在第一轮测试真实 TCP stream 与 UDP datagram 端到端数据往返。
		if round == 1 {
			appStack, cleanupApp := buildAppStack(t, tunDev)

			// 1. 测试 TCP 经 Cap312 stream 通道往返
			dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
			tcpConn, err := gonet.DialContextTCP(dialCtx, appStack, tcpip.FullAddress{
				NIC:  1,
				Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 1}),
				Port: 8080,
			}, ipv4.ProtocolNumber)
			dialCancel()
			if err != nil {
				cleanupApp()
				Stop()
				t.Fatalf("TCP dial through TUN -> v312 stream failed: %v", err)
			}
			wantTCP := []byte("hello-tsubasa-v313.05-cap312-stream")
			if _, err := tcpConn.Write(wantTCP); err != nil {
				_ = tcpConn.Close()
				cleanupApp()
				Stop()
				t.Fatalf("TCP write failed: %v", err)
			}
			_ = tcpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
			gotTCP := make([]byte, len(wantTCP))
			if _, err := io.ReadFull(tcpConn, gotTCP); err != nil {
				_ = tcpConn.Close()
				cleanupApp()
				Stop()
				t.Fatalf("TCP read echo failed: %v", err)
			}
			_ = tcpConn.Close()
			if !bytes.Equal(gotTCP, wantTCP) {
				cleanupApp()
				Stop()
				t.Fatalf("TCP echo mismatch: got %q want %q", gotTCP, wantTCP)
			}

			// 2. 测试非 53 端口 UDP 经 Cap312 datagram 通道往返
			udpConn, err := gonet.DialUDP(appStack, nil, &tcpip.FullAddress{
				NIC:  1,
				Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 2}),
				Port: 9090,
			}, ipv4.ProtocolNumber)
			if err != nil {
				cleanupApp()
				Stop()
				t.Fatalf("UDP dial through TUN -> v312 datagram failed: %v", err)
			}
			wantUDP := []byte("hello-tsubasa-v313.05-datagram")
			if _, err := udpConn.Write(wantUDP); err != nil {
				_ = udpConn.Close()
				cleanupApp()
				Stop()
				t.Fatalf("UDP write failed: %v", err)
			}
			_ = udpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
			gotUDP := make([]byte, 256)
			n, err := udpConn.Read(gotUDP)
			_ = udpConn.Close()
			if err != nil {
				cleanupApp()
				Stop()
				t.Fatalf("UDP read echo failed: %v", err)
			}
			if !bytes.Equal(gotUDP[:n], wantUDP) {
				cleanupApp()
				Stop()
				t.Fatalf("UDP echo mismatch: got %q want %q", gotUDP[:n], wantUDP)
			}

			cleanupApp()

			// 3. 验证 blockIPv6 对 IPv6 UDP 包生成 ICMPv6 Unreachable 回复。
			v6Pkt := makeIPv6UDPPacket()
			tunDev.in <- v6Pkt
			select {
			case reply := <-tunDev.out:
				if len(reply) < 48 || reply[0]>>4 != 6 || reply[6] != 58 || reply[40] != 1 {
					t.Fatalf("expected ICMPv6 unreachable reply, got len=%d ver=%d next=%d", len(reply), reply[0]>>4, reply[6])
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for Refuser6 ICMPv6 reply")
			}
		}

		// 验证优雅停机。
		Stop()
		select {
		case err := <-runErrCh:
			if err != nil {
				t.Fatalf("round %d RunWithPacketIO returned error after Stop: %v", round, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d timed out waiting for Stop", round)
		}

		events.mu.Lock()
		allLogs := strings.Join(events.logs, "\n")
		states := append([]string(nil), events.states...)
		events.mu.Unlock()

		if len(states) < 3 || states[0] != "connecting" || states[len(states)-1] != "stopped" {
			t.Fatalf("round %d unexpected states lifecycle: %v", round, states)
		}
		if !strings.Contains(allLogs, "313.05") || !strings.Contains(allLogs, "Cap312") || !strings.Contains(allLogs, "Cap313") || !strings.Contains(allLogs, "the exit takes streams") {
			t.Fatalf("round %d missing expected v313.05 diagnostic logs:\n%s", round, allLogs)
		}
	}
}

func makeIPv6UDPPacket() []byte {
	pkt := make([]byte, 40+8+4)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 12)
	pkt[6] = 17
	pkt[7] = 64
	copy(pkt[8:24], netip.MustParseAddr("fd09::2").AsSlice())
	copy(pkt[24:40], netip.MustParseAddr("2001:4860:4860::8888").AsSlice())
	binary.BigEndian.PutUint16(pkt[40:42], 50000)
	binary.BigEndian.PutUint16(pkt[42:44], 443)
	binary.BigEndian.PutUint16(pkt[44:46], 12)
	copy(pkt[48:52], []byte("ping"))
	return pkt
}

type fakeInjector struct {
	count int
}

func (f *fakeInjector) Inject([]byte) { f.count++ }

type fakeStreamClient struct {
	streams   bool
	datagrams bool
}

func (f fakeStreamClient) StreamsAvailable() bool                     { return f.streams }
func (f fakeStreamClient) DatagramsAvailable() bool                   { return f.datagrams }
func (f fakeStreamClient) OpenStream(string) (net.Conn, error)        { return nil, errors.New("unused") }
func (f fakeStreamClient) OpenUDP(string) (relay.DatagramFlow, error) { return nil, errors.New("unused") }

func TestStreamRouterDNSFallbackAndUDPStreams(t *testing.T) {
	inj := &fakeInjector{}
	r := newStreamRouter(inj, true, true, netip.MustParsePrefix("10.9.0.0/24"), netip.Prefix{})
	r.setClient(fakeStreamClient{streams: true, datagrams: true})

	// 发往 1.1.1.1:53 的 DNS UDP 包必须保留在原生 TUN 通道（返回 true，不注入 gVisor）。
	dnsPkt := makeIPv4UDPPacket([4]byte{10, 9, 0, 2}, [4]byte{1, 1, 1, 1}, 51000, 53)
	if !r.RouteOutbound(dnsPkt) {
		t.Fatalf("expected DNS port 53 UDP packet to remain on packet tunnel")
	}
	if inj.count != 0 {
		t.Fatalf("expected DNS packet not injected, got %d", inj.count)
	}

	// 发往 1.1.1.1:443 的非 DNS UDP 包应被导入 gVisor 走 Cap312 datagrams（返回 false）。
	quicPkt := makeIPv4UDPPacket([4]byte{10, 9, 0, 2}, [4]byte{1, 1, 1, 1}, 51001, 443)
	if r.RouteOutbound(quicPkt) {
		t.Fatalf("expected non-DNS UDP packet to be diverted to netstack datagrams")
	}
	if inj.count != 1 {
		t.Fatalf("expected 1 injected UDP packet, got %d", inj.count)
	}
}

func makeIPv4UDPPacket(src, dst [4]byte, sp, dp uint16) []byte {
	pkt := make([]byte, 20+8+4)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[20:22], sp)
	binary.BigEndian.PutUint16(pkt[22:24], dp)
	binary.BigEndian.PutUint16(pkt[24:26], 12)
	copy(pkt[28:32], []byte("test"))
	return pkt
}
