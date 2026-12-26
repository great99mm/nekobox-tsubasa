package engine

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/tun"
	"golang.org/x/sys/unix"
)

const maxTunPacketSize = 65535

// fdPacketIO 将 Android VpnService 移交的 tunFd 封装为 relay.PacketIO 与 relay.ReadWaker。
// 通过非阻塞 fd + Go netpoller 实现 SetReadDeadline 安全唤醒，避免 Stop 时永久阻塞或 fd 泄漏。
type fdPacketIO struct {
	file   *os.File
	buf    []byte
	wmu    sync.Mutex
	closed atomic.Bool
}

// newFDPacketIO 接管 tunFd 所有权，并确保其处于非阻塞模式以接入 Go netpoller。
func newFDPacketIO(fd int) (*fdPacketIO, error) {
	if fd < 0 {
		return nil, fmt.Errorf("invalid tun fd: %d", fd)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("set tun fd %d non-blocking: %w", fd, err)
	}
	f := os.NewFile(uintptr(fd), "android-tun")
	if f == nil {
		return nil, fmt.Errorf("wrap tun fd %d failed", fd)
	}
	return &fdPacketIO{
		file: f,
		buf:  make([]byte, maxTunPacketSize),
	}, nil
}

// ReadPacket 从 Android TUN 读取单个原始 IP 数据包。
func (d *fdPacketIO) ReadPacket() ([]byte, error) {
	for {
		n, err := d.file.Read(d.buf)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				_ = d.file.SetReadDeadline(time.Time{})
				return nil, relay.ErrNoPacket
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				_ = d.file.SetReadDeadline(time.Time{})
				return nil, relay.ErrNoPacket
			}
			return nil, err
		}
		if n == 0 {
			continue
		}
		return d.buf[:n], nil
	}
}

// WritePacket 向 Android TUN 写入单个原始 IP 数据包（并发安全）。
func (d *fdPacketIO) WritePacket(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	d.wmu.Lock()
	defer d.wmu.Unlock()
	if d.closed.Load() {
		return os.ErrClosed
	}
	_, err := d.file.Write(pkt)
	return err
}

// WakeRead 立即唤醒正在阻塞等待的 ReadPacket 调用。
func (d *fdPacketIO) WakeRead() {
	if d.closed.Load() {
		return
	}
	_ = d.file.SetReadDeadline(time.Now())
}

// Close 幂等关闭底层 tunFd，同时唤醒正在进行的读操作。
func (d *fdPacketIO) Close() error {
	if !d.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = d.file.SetReadDeadline(time.Now())
	return d.file.Close()
}

// tunBridge 在底层 PacketIO 之上统一处理 IPv6 拒绝、链路本地杂包过滤与流路由拦截。
type tunBridge struct {
	raw     relay.PacketIO
	router  relay.PacketRouter
	refuse6 bool
	carry6  bool
	v6      tun.Refuser6
	wmu     sync.Mutex
}

func newTunBridge(raw relay.PacketIO, router relay.PacketRouter, refuse6, carry6 bool) *tunBridge {
	return &tunBridge{
		raw:     raw,
		router:  router,
		refuse6: refuse6,
		carry6:  carry6,
	}
}

// WriteToApps 将需要返回给手机应用的 IP 包写入 TUN（供隧道与 gVisor 协议栈共用）。
func (b *tunBridge) WriteToApps(pkt []byte) error {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	return b.raw.WritePacket(pkt)
}

// ReadPacket 实现 relay.PacketIO：读取应用发出的包，执行 IPv6 策略与流分流。
// 被 streamRouter 接管的连接（返回 false）不会进入原生 TUN 通道。
func (b *tunBridge) ReadPacket() ([]byte, error) {
	for {
		pkt, err := b.raw.ReadPacket()
		if err != nil {
			return nil, err
		}
		if len(pkt) == 0 {
			continue
		}
		if pkt[0]>>4 == 6 {
			if !b.carry6 {
				if b.refuse6 {
					if reply := b.v6.Refuse(pkt, time.Now()); reply != nil {
						_ = b.WriteToApps(reply)
					}
				}
				continue
			}
			if isIPv6LinkTalk(pkt) {
				continue
			}
		}
		if b.router != nil && !b.router.RouteOutbound(pkt) {
			continue
		}
		return pkt, nil
	}
}

// WritePacket 实现 relay.PacketIO：将隧道解包后的下行 IP 包写回 TUN。
func (b *tunBridge) WritePacket(pkt []byte) error {
	if b.router != nil && !b.router.RouteInbound(pkt) {
		return nil
	}
	return b.WriteToApps(pkt)
}

// WakeRead 实现 relay.ReadWaker，透传给底层 PacketIO。
func (b *tunBridge) WakeRead() {
	if w, ok := b.raw.(relay.ReadWaker); ok {
		w.WakeRead()
	}
}

// Close 仅唤醒底层读，底层 fd 的最终关闭由引擎退出阶段统一负责，防止提前关闭影响 netstack 回写。
func (b *tunBridge) Close() error {
	b.WakeRead()
	return nil
}

// isIPv6LinkTalk 过滤系统自动发出的 ICMPv6 路由请求（RS）与 MLD 组播报告。
func isIPv6LinkTalk(p []byte) bool {
	const icmp6, hopByHop, hdrLen = 58, 0, 40
	if len(p) <= hdrLen || p[0]>>4 != 6 || p[24] != 0xff {
		return false
	}
	if p[6] == icmp6 {
		return p[hdrLen] == 133
	}
	return p[6] == hopByHop && len(p) > hdrLen+8 && p[hdrLen] == icmp6 &&
		(p[hdrLen+8] == 131 || p[hdrLen+8] == 132 || p[hdrLen+8] == 143)
}
