package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
)

// streamClient 抽象 *relay.Client 的流与数据报能力，便于在单测中注入替身。
type streamClient interface {
	StreamsAvailable() bool
	DatagramsAvailable() bool
	OpenStream(addr string) (net.Conn, error)
	OpenUDP(addr string) (relay.DatagramFlow, error)
}

type clientBox struct {
	c streamClient
}

type packetInjector interface {
	Inject(pkt []byte)
}

type flowKey struct {
	src netip.AddrPort
	dst netip.AddrPort
	udp bool
}

type flowState struct {
	stream  bool
	closing bool
	last    time.Time
}

const (
	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagACK = 0x10

	flowIdleTTL    = 30 * time.Minute
	flowClosingTTL = time.Minute
	udpFlowTTL     = 2 * time.Minute
	flowSweepEvery = 30 * time.Second
)

// streamRouter 参考 yamabiko v1.312.25 的 streamroute.go：
// 当服务端支持 streams 时，将新建 TCP 连接导向 gVisor -> OpenStream；
// 当服务端支持 datagrams 且允许 UDP 流时，将非 53 端口 UDP 流导向 gVisor -> OpenUDP；
// 其余流量（DNS/ICMP/旧连接/不支持 streams 时）自动回退到原生 TUN 包通道。
type streamRouter struct {
	client atomic.Pointer[clientBox]
	engine packetInjector
	tcp    bool
	udp    bool
	own4   netip.Prefix
	own6   netip.Prefix

	mu        sync.Mutex
	flows     map[flowKey]*flowState
	lastSweep time.Time
	now       func() time.Time
}

func newStreamRouter(engine packetInjector, tcpOn, udpOn bool, own4, own6 netip.Prefix) *streamRouter {
	return &streamRouter{
		engine: engine,
		tcp:    tcpOn,
		udp:    udpOn,
		own4:   own4,
		own6:   own6,
		flows:  make(map[flowKey]*flowState),
		now:    time.Now,
	}
}

func (r *streamRouter) setClient(c streamClient) {
	if c == nil {
		r.client.Store(nil)
		return
	}
	r.client.Store(&clientBox{c: c})
}

func (r *streamRouter) setEngine(e packetInjector) {
	r.engine = e
}

// available 判断发往 dst 的新建流是否可以走 Tsubasa stream / datagram 通道。
func (r *streamRouter) available(isUDP bool, dst netip.Addr) bool {
	box := r.client.Load()
	if box == nil || box.c == nil {
		return false
	}
	// 发往 TUN 自身网段内部地址（例如网关 ping / 内网通信）保持走包通道。
	if (r.own4.IsValid() && r.own4.Contains(dst)) || (r.own6.IsValid() && r.own6.Contains(dst)) {
		return false
	}
	if isUDP {
		return r.udp && box.c.DatagramsAvailable()
	}
	return r.tcp && box.c.StreamsAvailable()
}

// DialContext 实现 streamDialer，为 gVisor 协议栈打开对应的 Tsubasa TCP 流或 UDP 数据报流。
func (r *streamRouter) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	box := r.client.Load()
	if box == nil || box.c == nil {
		return nil, errors.New("tsubasa: stream client unavailable")
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		return box.c.OpenStream(addr)
	case "udp", "udp4", "udp6":
		flow, err := box.c.OpenUDP(addr)
		if err != nil {
			return nil, err
		}
		return &datagramConn{flow: flow, remote: addr}, nil
	default:
		return nil, errors.New("tsubasa: unsupported stream network " + network)
	}
}

// RouteOutbound 决定出站 IP 包是否继续留在原生 TUN 包通道（true）或已被流栈接管（false）。
func (r *streamRouter) RouteOutbound(pkt []byte) bool {
	if r.engine == nil {
		return true
	}
	key, flags, ok := parseTCPFlow(pkt)
	if !ok {
		var isUDP bool
		if key, isUDP = parseUDPFlow(pkt); !isUDP || key.dst.Port() == 53 {
			// DNS（53 端口）、ICMP 等协议继续走原生 TUN 包通道，兼容全版本服务端。
			return true
		}
		flags = tcpFlagSYN
	}

	now := r.now()
	r.mu.Lock()
	st := r.flows[key]
	if st == nil {
		if flags&tcpFlagSYN == 0 || flags&tcpFlagACK != 0 {
			r.mu.Unlock()
			// 已存在的连接继续走原通道，避免中途切道导致断流。
			return true
		}
		useStream := r.available(key.udp, key.dst.Addr())
		st = &flowState{stream: useStream}
		r.flows[key] = st
	}
	st.last = now
	if flags&(tcpFlagFIN|tcpFlagRST) != 0 {
		st.closing = true
	}
	useStream := st.stream
	if now.Sub(r.lastSweep) >= flowSweepEvery {
		r.sweepLocked(now)
	}
	r.mu.Unlock()

	if !useStream {
		return true
	}
	r.engine.Inject(pkt)
	return false
}

// RouteInbound 不拦截下行原生包，全部放行回 TUN。
func (r *streamRouter) RouteInbound([]byte) bool { return true }

func (r *streamRouter) sweepLocked(now time.Time) {
	r.lastSweep = now
	for k, f := range r.flows {
		idle := now.Sub(f.last)
		if idle > flowIdleTTL || (f.closing && idle > flowClosingTTL) || (k.udp && idle > udpFlowTTL) {
			delete(r.flows, k)
		}
	}
}

func parseTCPFlow(pkt []byte) (key flowKey, flags byte, ok bool) {
	if len(pkt) < 1 {
		return key, 0, false
	}
	var src, dst netip.Addr
	var off int
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 || pkt[9] != 6 {
			return key, 0, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
			return key, 0, false
		}
		src = netip.AddrFrom4([4]byte(pkt[12:16]))
		dst = netip.AddrFrom4([4]byte(pkt[16:20]))
		off = ihl
	case 6:
		if len(pkt) < 40 || pkt[6] != 6 {
			return key, 0, false
		}
		src = netip.AddrFrom16([16]byte(pkt[8:24]))
		dst = netip.AddrFrom16([16]byte(pkt[24:40]))
		off = 40
	default:
		return key, 0, false
	}
	if len(pkt) < off+14 {
		return key, 0, false
	}
	sp := binary.BigEndian.Uint16(pkt[off : off+2])
	dp := binary.BigEndian.Uint16(pkt[off+2 : off+4])
	return flowKey{
		src: netip.AddrPortFrom(src, sp),
		dst: netip.AddrPortFrom(dst, dp),
	}, pkt[off+13], true
}

func parseUDPFlow(pkt []byte) (key flowKey, ok bool) {
	if len(pkt) < 1 {
		return key, false
	}
	var src, dst netip.Addr
	var off int
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 || pkt[9] != 17 {
			return key, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
			return key, false
		}
		src = netip.AddrFrom4([4]byte(pkt[12:16]))
		dst = netip.AddrFrom4([4]byte(pkt[16:20]))
		off = ihl
	case 6:
		if len(pkt) < 40 || pkt[6] != 17 {
			return key, false
		}
		src = netip.AddrFrom16([16]byte(pkt[8:24]))
		dst = netip.AddrFrom16([16]byte(pkt[24:40]))
		off = 40
	default:
		return key, false
	}
	if len(pkt) < off+8 {
		return key, false
	}
	sp := binary.BigEndian.Uint16(pkt[off : off+2])
	dp := binary.BigEndian.Uint16(pkt[off+2 : off+4])
	return flowKey{
		src: netip.AddrPortFrom(src, sp),
		dst: netip.AddrPortFrom(dst, dp),
		udp: true,
	}, true
}

// datagramConn 将 relay.DatagramFlow 适配为 net.Conn 供 gVisor UDP 转发器使用。
type datagramConn struct {
	flow   relay.DatagramFlow
	remote string
}

func (c *datagramConn) Read(p []byte) (int, error) {
	b, err := c.flow.ReadDatagram()
	if err != nil {
		return 0, err
	}
	return copy(p, b), nil
}

func (c *datagramConn) Write(p []byte) (int, error) {
	if err := c.flow.SendDatagram(p); err != nil && !errors.Is(err, relay.ErrDatagramTooLarge) {
		return 0, err
	}
	return len(p), nil
}

func (c *datagramConn) Close() error                       { return c.flow.Close() }
func (c *datagramConn) LocalAddr() net.Addr                { return datagramAddr("local") }
func (c *datagramConn) RemoteAddr() net.Addr               { return datagramAddr(c.remote) }
func (c *datagramConn) SetDeadline(t time.Time) error      { return c.flow.SetReadDeadline(t) }
func (c *datagramConn) SetReadDeadline(t time.Time) error  { return c.flow.SetReadDeadline(t) }
func (c *datagramConn) SetWriteDeadline(t time.Time) error { return nil }

type datagramAddr string

func (a datagramAddr) Network() string { return "udp" }
func (a datagramAddr) String() string  { return string(a) }

var _ relay.PacketRouter = (*streamRouter)(nil)
