package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/netcfg"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// EngineVersion 标识当前 Android 引擎适配的 Tsubasa 官方核心版本。
const EngineVersion = "313.05"

// sharedHellos 在同一 VPN 进程生命周期内记忆各服务端是否支持浏览器格式 QUIC Hello（CapTwoKeys），
// 避免节点重连时重复发送兼容探测包。
var sharedHellos = &relay.Hellos{}

// Config 对应 NekoBox 通过 Engine.start 传入的 JSON 配置结构。
// 同时完整兼容旧版 nekobox-tsubasa 字段以及 v312.25 / v313.05 新增字段。
type Config struct {
	Name             string   `json:"name"`
	Servers          []string `json:"servers"`
	Password         string   `json:"password"`
	FEC              *bool    `json:"fec"`
	FECGen           int      `json:"fecGen"`
	FECMin           int      `json:"fecMin"`
	FECTarget        float64  `json:"fecTarget"`
	HARQ             *bool    `json:"harq"`
	Obfs             bool     `json:"obfs"`
	ObfsPrefix       string   `json:"obfsPrefix"`
	Paths            int      `json:"paths"`
	Transport        string   `json:"transport"`
	WireMTU          int      `json:"wireMtu"`
	TunMTU           int      `json:"tunMtu"`
	TunAddr          string   `json:"tunAddr"`
	TunAddr6         string   `json:"tunAddr6"`
	DNS              []string `json:"dns"`
	BlockIPv6        *bool    `json:"blockIPv6"`
	Calibrate        *bool    `json:"calibrate"`
	PMTU             *bool    `json:"pmtu"`
	Reorder          *bool    `json:"reorder"`
	KeepaliveSeconds int      `json:"keepaliveSeconds"`
	HopSeconds       int      `json:"hopSeconds"`
	PortRange        string   `json:"portRange"`
	PortHopSeconds   int      `json:"portHopSeconds"`

	// v1.312.25 / v313.05 新增字段
	Look       string `json:"look"`
	SNI        string `json:"sni"`
	LookName   string `json:"lookName"` // sni 的兼容别名
	Hello      string `json:"hello"`    // v313.05：如 "browser" 表示服务端支持 CapTwoKeys 浏览器 Hello
	Also       string `json:"also"`
	Rests      *bool  `json:"rests"`
	StreamsTCP *bool  `json:"streamsTcp"`
	StreamsUDP *bool  `json:"streamsUdp"`
}

// PortRange 表示闭区间 [First, Last] 的有效目标端口范围。
type PortRange struct {
	First int
	Last  int
}

// Valid 返回端口范围是否合法（包含至少两个端口）。
func (r PortRange) Valid() bool {
	return r.First >= 1 && r.Last <= 65535 && r.First < r.Last
}

// String 以 "first-last" 形式格式化端口范围。
func (r PortRange) String() string {
	if !r.Valid() {
		return ""
	}
	return fmt.Sprintf("%d-%d", r.First, r.Last)
}

// ParsedConfig 是经过默认值补全、互斥修正与合法性校验后的运行时配置。
type ParsedConfig struct {
	Raw            Config
	Servers        []*net.UDPAddr
	Also           []netip.AddrPort
	Inner          []netip.Prefix
	TunV4          netip.Prefix
	TunV6          netip.Prefix
	TunMTU         int
	WireMTU        int
	FEC            bool
	FECGen         int
	FECMin         int
	FECTarget      float64
	HARQ           bool
	Obfs           bool
	ObfsPrefix     string
	Look           string
	SNI            string
	Hello          string
	TwoKeys        bool
	Rests          bool
	Paths          int
	Transport      string
	BlockIPv6      bool
	CarryIPv6      bool
	Calibrate      bool
	PMTU           bool
	Reorder        bool
	Keepalive      time.Duration
	Hop            time.Duration
	PortRange      PortRange
	PortHopSeconds int
	StreamsTCP     bool
	StreamsUDP     bool
}

// ParseConfig 解析并校验 NekoBox 传入的 JSON 配置字符串。
func ParseConfig(rawJSON string) (*ParsedConfig, error) {
	if strings.TrimSpace(rawJSON) == "" {
		return nil, errors.New("tsubasa config json is empty")
	}
	var cfg Config
	if err := json.Unmarshal([]byte(rawJSON), &cfg); err != nil {
		return nil, fmt.Errorf("parse tsubasa config json: %w", err)
	}
	return cfg.Normalize()
}

// Normalize 补齐默认值、处理 v313.05 约束并校验所有字段。
func (c Config) Normalize() (*ParsedConfig, error) {
	if len(c.Servers) == 0 {
		return nil, errors.New("tsubasa config: at least one server is required")
	}
	if c.Password == "" {
		return nil, errors.New("tsubasa config: password is required")
	}

	servers := make([]*net.UDPAddr, 0, len(c.Servers))
	for _, s := range c.Servers {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		addr, err := resolveUDPServer(trimmed)
		if err != nil {
			return nil, fmt.Errorf("tsubasa config: invalid server %q: %w", trimmed, err)
		}
		servers = append(servers, addr)
	}
	if len(servers) == 0 {
		return nil, errors.New("tsubasa config: no valid server address")
	}

	also, err := parseAlso(c.Also)
	if err != nil {
		return nil, err
	}

	pr, err := ParsePortRange(c.PortRange)
	if err != nil {
		return nil, err
	}
	portHopSeconds := c.PortHopSeconds
	if portHopSeconds < 0 {
		portHopSeconds = 0
	} else if portHopSeconds > 0 && portHopSeconds < 5 {
		portHopSeconds = 5
	}

	// 兼容旧 transport 值以及官方订阅中的 faketcp-auto。
	transport := strings.ToLower(strings.TrimSpace(c.Transport))
	switch transport {
	case "", "udp", "tcp":
		transport = "udp"
	case "faketcp-auto", "auto":
		transport = "auto"
	case "faketcp":
		transport = "faketcp"
	default:
		return nil, fmt.Errorf("tsubasa config: unsupported transport %q", c.Transport)
	}

	look := strings.ToLower(strings.TrimSpace(c.Look))
	sni := strings.TrimSpace(c.SNI)
	if sni == "" {
		sni = strings.TrimSpace(c.LookName)
	}
	hello := strings.ToLower(strings.TrimSpace(c.Hello))
	twoKeys := hello == "browser"
	obfs := c.Obfs
	obfsPrefix := strings.ToLower(strings.TrimSpace(c.ObfsPrefix))
	// 遵循 v313.05 反指纹策略：未显式指定时保持 "" / "none"，
	// 让底层 obfsMode() 在 UDP 上使用无固定 17 03 03 头的 ModePlain，faketcp 自动使用 ModeTLS；
	// 显式传入 "tls" 时仍保持向后兼容不报错。
	switch obfsPrefix {
	case "", "none", "tls":
	default:
		return nil, fmt.Errorf("tsubasa config: invalid obfsPrefix %q", c.ObfsPrefix)
	}

	// 遵循 v313.05 relay.Config.Validate() 规则：
	// 1. look="quic" 或 "tls" 与 obfs 互斥，启用 look 时自动关闭 obfs；
	// 2. look 为空时必须清空 LookName，否则校验报错；
	// 3. 启用 look 时必须提供 sni（LookName）。
	switch look {
	case "":
		sni = ""
	case "quic", "tls":
		obfs = false
		obfsPrefix = ""
		if sni == "" {
			return nil, fmt.Errorf("tsubasa config: look=%q requires sni", look)
		}
	default:
		return nil, fmt.Errorf("tsubasa config: invalid look %q", c.Look)
	}

	// rests 在 look=="quic" 时默认开启，让空闲连接像浏览器 QUIC 一样自然休眠。
	rests := look == "quic"
	if c.Rests != nil {
		rests = *c.Rests
	}

	paths := c.Paths
	if paths <= 0 {
		paths = 4
	} else if paths > crypto.MaxPaths {
		paths = crypto.MaxPaths
	}

	wireMTU := c.WireMTU
	if wireMTU <= 0 {
		wireMTU = 1452
	}
	tunMTU := c.TunMTU
	if tunMTU <= 0 {
		tunMTU = 1380
	}

	fecGen := c.FECGen
	if fecGen <= 0 {
		fecGen = 16
	}
	fecMin := c.FECMin
	if fecMin < 0 {
		fecMin = 0
	}
	fecTarget := c.FECTarget
	if fecTarget <= 0 || fecTarget >= 1 {
		fecTarget = 0.001
	}

	blockIPv6 := boolOrDefault(c.BlockIPv6, true)
	tunAddr := strings.TrimSpace(c.TunAddr)
	if tunAddr == "" {
		tunAddr = "10.9.0.2/24"
	}
	tunAddr6 := strings.TrimSpace(c.TunAddr6)
	tunSpec := tunAddr
	if tunAddr6 != "" {
		tunSpec = tunAddr + "," + tunAddr6
	}
	v4, v6, err := netcfg.TunAddrs(tunSpec)
	if err != nil {
		return nil, fmt.Errorf("tsubasa config: invalid tunAddr %q: %w", tunSpec, err)
	}
	carryIPv6 := !blockIPv6 && v6.IsValid()

	var inner []netip.Prefix
	if v4.IsValid() {
		inner = append(inner, netip.PrefixFrom(v4.Addr(), v4.Addr().BitLen()))
	}
	if carryIPv6 {
		inner = append(inner, netip.PrefixFrom(v6.Addr(), v6.Addr().BitLen()))
	}

	keepaliveSec := c.KeepaliveSeconds
	if keepaliveSec <= 0 {
		keepaliveSec = 15
	}
	var hop time.Duration
	if c.HopSeconds > 0 {
		hop = time.Duration(c.HopSeconds) * time.Second
	} else if c.HopSeconds < 0 {
		hop = -1
	}

	return &ParsedConfig{
		Raw:            c,
		Servers:        servers,
		Also:           also,
		Inner:          inner,
		TunV4:          v4,
		TunV6:          v6,
		TunMTU:         tunMTU,
		WireMTU:        wireMTU,
		FEC:            boolOrDefault(c.FEC, true),
		FECGen:         fecGen,
		FECMin:         fecMin,
		FECTarget:      fecTarget,
		HARQ:           boolOrDefault(c.HARQ, true),
		Obfs:           obfs,
		ObfsPrefix:     obfsPrefix,
		Look:           look,
		SNI:            sni,
		Hello:          hello,
		TwoKeys:        twoKeys,
		Rests:          rests,
		Paths:          paths,
		Transport:      transport,
		BlockIPv6:      blockIPv6,
		CarryIPv6:      carryIPv6,
		Calibrate:      boolOrDefault(c.Calibrate, true),
		PMTU:           boolOrDefault(c.PMTU, true),
		Reorder:        boolOrDefault(c.Reorder, true),
		Keepalive:      time.Duration(keepaliveSec) * time.Second,
		Hop:            hop,
		PortRange:      pr,
		PortHopSeconds: portHopSeconds,
		StreamsTCP:     boolOrDefault(c.StreamsTCP, true),
		StreamsUDP:     boolOrDefault(c.StreamsUDP, true),
	}, nil
}

// BuildRelayConfig 将解析后的配置转换为 tsubasa v313.05 的 relay.Config。
// PSK 派生耗时且需短暂内存，放在此处统一完成并校验配置合法性。
func (p *ParsedConfig) BuildRelayConfig(psk []byte) (relay.Config, error) {
	if len(psk) == 0 {
		psk = crypto.DerivePSK(p.Raw.Password)
	}
	cfg := relay.Config{
		PSK:        psk,
		Win:        sizing.Window{},
		MaxWire:    p.WireMTU,
		Policy:     sizing.Auto,
		Calibrate:  p.Calibrate,
		Hellos:     sharedHellos,
		FEC: relay.FECConfig{
			Enabled:        p.FEC,
			MaxGen:         p.FECGen,
			MinRedundancy:  p.FECMin,
			ResidualTarget: p.FECTarget,
			HARQ:           p.HARQ,
		},
		Obfs:       p.Obfs,
		ObfsPrefix: p.ObfsPrefix,
		Look:       p.Look,
		LookName:   p.SNI,
		TwoKeys:    p.TwoKeys,
		Also:       p.Also,
		Transport:  p.Transport,
		Reorder:    p.Reorder,
		Paths:      p.Paths,
		Hop:        p.Hop,
		Rests:      p.Rests,
		Inner:      p.Inner,
		BlockIPv6:  p.BlockIPv6,
		// Android VPN 进程内存配额有限，限制单连接与总流窗口避免 OOM。
		ConnWindow:       16 << 20,
		StreamWindow:     4 << 20,
		StreamSendBuffer: 2 << 20,
	}
	cfg.Calib.DiscoverMTU = p.PMTU
	if err := cfg.Validate(); err != nil {
		return relay.Config{}, err
	}
	return cfg, nil
}

// ParsePortRange 解析 "first-last" 格式端口范围；空字符串代表未启用。
func ParsePortRange(raw string) (PortRange, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return PortRange{}, nil
	}
	firstText, lastText, ok := strings.Cut(trimmed, "-")
	if !ok {
		return PortRange{}, fmt.Errorf("tsubasa config: invalid portRange %q", raw)
	}
	first, err1 := strconv.Atoi(strings.TrimSpace(firstText))
	last, err2 := strconv.Atoi(strings.TrimSpace(lastText))
	if err1 != nil || err2 != nil || first < 1 || last > 65535 || first >= last {
		return PortRange{}, fmt.Errorf("tsubasa config: invalid portRange %q", raw)
	}
	return PortRange{First: first, Last: last}, nil
}

// parseAlso 解析逗号分隔的额外地址列表（支持裸 IP 或 IP:PORT）。
func parseAlso(raw string) ([]netip.AddrPort, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var out []netip.AddrPort
	for _, part := range strings.Split(trimmed, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		if addr, err := netip.ParseAddr(item); err == nil {
			out = append(out, netip.AddrPortFrom(addr.Unmap(), 0))
			continue
		}
		if ap, err := netip.ParseAddrPort(item); err == nil && ap.Port() != 0 {
			out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
			continue
		}
		return nil, fmt.Errorf("tsubasa config: invalid also entry %q (want IP or IP:PORT)", item)
	}
	return out, nil
}

// resolveUDPServer 将 "host:port" 或 "[ipv6]:port" 解析为 *net.UDPAddr。
func resolveUDPServer(addr string) (*net.UDPAddr, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("bad port %q", portText)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), uint16(port))), nil
	}
	return net.ResolveUDPAddr("udp", addr)
}

func boolOrDefault(ptr *bool, fallback bool) bool {
	if ptr == nil {
		return fallback
	}
	return *ptr
}
