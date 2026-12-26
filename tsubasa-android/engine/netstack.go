package engine

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/ferry"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"
)

const (
	netstackNICID   = 1
	netstackMaxMTU  = 65535
	netstackDialTO  = 10 * time.Second
	netstackUDPIdle = 60 * time.Second
)

// streamDialer 由 streamRouter 实现，负责将 gVisor 终结的 TCP/UDP 流转交给 Tsubasa 流通道。
type streamDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// netstackEngine 封装 gVisor 用户态 TCP/IP 协议栈。
// 当服务端支持 v1.312.25 streams/datagrams 时，应用流量在本地终结并转为 Tsubasa 流传输。
type netstackEngine struct {
	stack     *stack.Stack
	ep        *channel.Endpoint
	dialer    streamDialer
	out       func([]byte) error
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	relays    sync.WaitGroup
	closeOnce sync.Once

	cTCP      atomic.Uint64
	cUDP      atomic.Uint64
	cDialFail atomic.Uint64
}

// newNetstackEngine 创建并初始化 gVisor 用户态协议栈。
func newNetstackEngine(mtu uint32, dialer streamDialer, out func([]byte) error) (*netstackEngine, error) {
	if mtu == 0 || mtu > netstackMaxMTU {
		return nil, fmt.Errorf("netstack: mtu %d out of range 1..%d", mtu, netstackMaxMTU)
	}
	if dialer == nil {
		return nil, fmt.Errorf("netstack: dialer is required")
	}
	if out == nil {
		return nil, fmt.Errorf("netstack: packet output callback is required")
	}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})
	ep := channel.New(512, mtu, "")
	keep := false
	defer func() {
		if !keep {
			ep.Close()
			s.Close()
		}
	}()

	if err := s.CreateNIC(netstackNICID, ep); err != nil {
		return nil, fmt.Errorf("netstack: create NIC: %s", err.String())
	}
	if err := s.SetPromiscuousMode(netstackNICID, true); err != nil {
		return nil, fmt.Errorf("netstack: promiscuous: %s", err.String())
	}
	if err := s.SetSpoofing(netstackNICID, true); err != nil {
		return nil, fmt.Errorf("netstack: spoofing: %s", err.String())
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: netstackNICID},
		{Destination: header.IPv6EmptySubnet, NIC: netstackNICID},
	})

	// 缩短本地 TIME_WAIT，避免高频短连接复用源端口时被旧状态阻塞。
	waits := tcpip.TCPTimeWaitTimeoutOption(10 * time.Millisecond)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &waits); err != nil {
		return nil, fmt.Errorf("netstack: set TIME_WAIT: %s", err.String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	e := &netstackEngine{
		stack:  s,
		ep:     ep,
		dialer: dialer,
		out:    out,
		ctx:    ctx,
		cancel: cancel,
	}

	tcpFwd := tcp.NewForwarder(s, 0, 2048, e.onTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(s, e.onUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	keep = true
	return e, nil
}

// Inject 将从 TUN 捕获的原始 IP 包注入 gVisor 协议栈。
func (e *netstackEngine) Inject(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	var proto tcpip.NetworkProtocolNumber
	switch pkt[0] >> 4 {
	case 4:
		proto = header.IPv4ProtocolNumber
	case 6:
		proto = header.IPv6ProtocolNumber
	default:
		return
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pkt),
	})
	e.ep.InjectInbound(proto, pkb)
	pkb.DecRef()
}

// Run 持续读取 gVisor 协议栈生成的响应包并写回 TUN，直至 ctx 取消。
func (e *netstackEngine) Run(ctx context.Context) {
	for {
		pkb := e.ep.ReadContext(ctx)
		if pkb == nil {
			return
		}
		buf := pkb.ToBuffer()
		_ = e.out(buf.Flatten())
		buf.Release()
		pkb.DecRef()
	}
}

// Close 幂等关闭协议栈并等待全部转发协程优雅退出，防止 goroutine 泄漏。
func (e *netstackEngine) Close() {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.cancel()
		e.mu.Unlock()
		e.ep.Close()
		e.stack.Close()
		e.relays.Wait()
	})
}

func (e *netstackEngine) onTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	go e.relay("tcp", ferry.StackTCP(&wq, ep), id)
}

func (e *netstackEngine) onUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		return false
	}
	go e.relay("udp", ferry.StackUDP(&wq, ep), id)
	return true
}

// relay 打开对应的 Tsubasa stream/datagram 并与本地连接双向桥接。
func (e *netstackEngine) relay(network string, app net.Conn, id stack.TransportEndpointID) {
	e.mu.Lock()
	if e.ctx.Err() != nil {
		e.mu.Unlock()
		_ = app.Close()
		return
	}
	e.relays.Add(1)
	e.mu.Unlock()
	defer e.relays.Done()
	defer app.Close()

	stopApp := context.AfterFunc(e.ctx, func() { _ = app.Close() })
	defer stopApp()

	dctx, cancel := context.WithTimeout(e.ctx, netstackDialTO)
	remote, err := e.dialer.DialContext(dctx, network, endpointDst(id))
	cancel()
	if err != nil {
		e.cDialFail.Add(1)
		return
	}
	defer remote.Close()

	stopRemote := context.AfterFunc(e.ctx, func() { _ = remote.Close() })
	defer stopRemote()

	if network == "tcp" {
		e.cTCP.Add(1)
		ferry.Join(app, remote)
		return
	}
	e.cUDP.Add(1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyUDPIdle(app, remote, netstackUDPIdle)
	}()
	copyUDPIdle(remote, app, netstackUDPIdle)
	<-done
}

// copyUDPIdle 按数据报逐包转发，并在持续空闲超过 idle 后双向关闭回收资源。
func copyUDPIdle(dst, src net.Conn, idle time.Duration) {
	defer dst.Close()
	timer := time.AfterFunc(idle, func() { _ = src.Close() })
	defer timer.Stop()
	for {
		var werr error
		err := ferry.Datagram(src, func(p []byte) {
			timer.Reset(idle)
			_, werr = dst.Write(p)
		})
		if err != nil || werr != nil {
			return
		}
	}
}

// endpointDst 从 gVisor Forwarder 的 endpoint ID 提取应用访问的目标 host:port。
func endpointDst(id stack.TransportEndpointID) string {
	ip := net.IP(id.LocalAddress.AsSlice())
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(id.LocalPort)))
}
