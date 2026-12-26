package engine

import (
	"context"
	"math/rand/v2"
	"net"
	"slices"
	"time"
)

const maxPortHopTargets = 128

// portSwitcher 抽象 *relay.Client 的多端点无损切换接口，便于单元测试。
type portSwitcher interface {
	ActiveServer() int
	ServerCount() int
	SwitchTo(i int) error
}

// buildHopTargets 根据基础服务器列表与端口范围构造端口跳跃候选地址表。
// 当未启用端口跳跃（portHopSeconds < 5 或 portRange 无效）时，原样返回 baseServers。
// 当启用端口跳跃时：
// 1. 首项始终保留原始 baseServers[0]，保证首次握手命中主端口；
// 2. 小范围端口（<= 128 个）全部展开；大范围端口（如 30000-50000）随机均匀采样不超过 128 个端口，
//    控制内存占用同时保证跳跃随机性；
// 3. 其余备用服务器保留在列表尾部，不影响故障切换。
func buildHopTargets(baseServers []*net.UDPAddr, pr PortRange, portHopSeconds int, rng *rand.Rand) []*net.UDPAddr {
	if len(baseServers) == 0 || !pr.Valid() || portHopSeconds < 5 {
		return cloneUDPAddrs(baseServers)
	}
	if rng == nil {
		rng = rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), uint64(pr.First)<<16|uint64(pr.Last)))
	}

	primary := baseServers[0]
	span := pr.Last - pr.First + 1
	ports := make([]int, 0, min(span, maxPortHopTargets))
	if span <= maxPortHopTargets {
		for p := pr.First; p <= pr.Last; p++ {
			ports = append(ports, p)
		}
	} else {
		// 均匀抽取不重复的目标端口，覆盖全范围。
		seen := make(map[int]struct{}, maxPortHopTargets)
		if primary.Port >= pr.First && primary.Port <= pr.Last {
			seen[primary.Port] = struct{}{}
			ports = append(ports, primary.Port)
		}
		for len(ports) < maxPortHopTargets {
			p := pr.First + rng.IntN(span)
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
			ports = append(ports, p)
		}
	}

	// 将主端口置于首位，其余端口洗牌避免固定顺序指纹。
	out := make([]*net.UDPAddr, 0, len(ports)+len(baseServers))
	out = append(out, cloneUDPAddr(primary))

	others := make([]int, 0, len(ports))
	for _, p := range ports {
		if p != primary.Port {
			others = append(others, p)
		}
	}
	rng.Shuffle(len(others), func(i, j int) { others[i], others[j] = others[j], others[i] })
	for _, p := range others {
		cp := cloneUDPAddr(primary)
		cp.Port = p
		out = append(out, cp)
	}

	// 追加原有额外服务器，去重保留。
	for _, extra := range baseServers[1:] {
		if !slices.ContainsFunc(out, func(a *net.UDPAddr) bool {
			return a.Port == extra.Port && a.IP.Equal(extra.IP) && a.Zone == extra.Zone
		}) {
			out = append(out, cloneUDPAddr(extra))
		}
	}
	return out
}

// runPortHopLoop 按指定间隔通过 SwitchTo 执行 make-before-break 端口轮换。
// 若单次切换失败，relay.Client 会自动保留旧会话继续工作，不影响当前流量。
func runPortHopLoop(ctx context.Context, client portSwitcher, targets []*net.UDPAddr, interval time.Duration, logf func(string, ...any)) {
	if client == nil || interval <= 0 || client.ServerCount() < 2 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			n := client.ServerCount()
			if n < 2 {
				continue
			}
			cur := client.ActiveServer()
			next := (cur + 1) % n
			if err := client.SwitchTo(next); err != nil {
				if logf != nil {
					logf("port hop switch failed (index %d -> %d): %v", cur, next, err)
				}
				continue
			}
			if logf != nil {
				if next < len(targets) {
					logf("port hop switched to port %d (%d/%d)", targets[next].Port, next+1, n)
				} else {
					logf("port hop switched to index %d/%d", next+1, n)
				}
			}
		}
	}
}

func cloneUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	cp := *a
	cp.IP = append(net.IP(nil), a.IP...)
	return &cp
}

func cloneUDPAddrs(addrs []*net.UDPAddr) []*net.UDPAddr {
	out := make([]*net.UDPAddr, len(addrs))
	for i, a := range addrs {
		out[i] = cloneUDPAddr(a)
	}
	return out
}
