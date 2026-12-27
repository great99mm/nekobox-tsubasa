package engine

import "github.com/AFK-in-RL/tsubasa/netstack"

// netstackEngine 直接复用 tsubasa v313.05 官方 netstack.Engine（含低内存零缓冲等待与 UDP 提速优化）。
type netstackEngine = netstack.Engine

// newNetstackEngine 创建并初始化 gVisor 用户态协议栈。
func newNetstackEngine(mtu uint32, dialer netstack.Dialer, out func([]byte) error) (*netstackEngine, error) {
	return netstack.New(mtu, dialer, out)
}
