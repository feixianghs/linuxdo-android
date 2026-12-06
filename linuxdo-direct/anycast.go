package main

import (
	"context"
	"crypto/tls"
	"net"
	"sort"
	"sync"
	"time"
)

// AnycastNode 池中单个节点的健康状态。对应 android 版 AnycastPool。
type AnycastNode struct {
	IP          string
	LatencyMS   int64 // -1 表示尚未探测
	Failures    int
	LastProbe   time.Time
	LastSuccess time.Time
}

const (
	unprobed         = int64(-1)
	failureTolerance = 2 // 连续失败达到该次数才判死;1 次失败多为瞬时抖动
	penaltyWindow    = 3 * time.Minute
)

// AnycastPool Cloudflare 泛播节点池,线程安全。
// 核心策略与 android 版一致:
//   - 粘性赢家:健康赢家不变则所有请求首选它,避免出口 POP 漂移触发 CF 风控
//   - 并发探测限流 4 路:全量并发会让延迟测量失真
//   - 失败保留历史延迟,靠连续失败计数定罪
type AnycastPool struct {
	mu       sync.Mutex
	nodes    map[string]*AnycastNode
	order    []string // 种子顺序即优先级
	winner   string
	probing  bool
	lastFull time.Time
	// prober 对节点做健康探测;由上层注入(带 ECH 的握手),未设置时用普通 TLS。
	prober func(ctx context.Context, ip string) (int64, bool)
}

func NewAnycastPool(seeds []string) *AnycastPool {
	p := &AnycastPool{nodes: make(map[string]*AnycastNode, len(seeds)), order: append([]string(nil), seeds...)}
	for _, ip := range seeds {
		p.nodes[ip] = &AnycastNode{IP: ip, LatencyMS: unprobed}
	}
	p.prober = probeTLS
	return p
}

// SetProber 注入健康探测函数(带 ECH 的握手)。
func (p *AnycastPool) SetProber(fn func(ctx context.Context, ip string) (int64, bool)) {
	if fn != nil {
		p.mu.Lock()
		p.prober = fn
		p.mu.Unlock()
	}
}

func (n *AnycastNode) probed() bool  { return n.LatencyMS != unprobed }
func (n *AnycastNode) tried() bool   { return n.probed() || n.Failures > 0 }
func (n *AnycastNode) healthy() bool { return n.probed() && n.Failures < failureTolerance }

// snapshot 返回按优先级排序的节点副本(健康优先→延迟低者优先→未探测→已失败)。
func (p *AnycastPool) snapshot() []*AnycastNode {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*AnycastNode, 0, len(p.nodes))
	for _, ip := range p.order {
		if n, ok := p.nodes[ip]; ok {
			out = append(out, n)
		}
	}
	rank := func(n *AnycastNode) int {
		switch {
		case n.healthy():
			return 0
		case !n.tried():
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if rank(a) != rank(b) {
			return rank(a) < rank(b)
		}
		if rank(a) == 0 {
			if a.Failures != b.Failures {
				return a.Failures < b.Failures
			}
			return a.LatencyMS < b.LatencyMS
		}
		return a.Failures < b.Failures
	})
	return out
}

// Ordered 返回可用 IP 列表,粘性赢家置于首位。
func (p *AnycastPool) Ordered() []string {
	all := []string{}
	for _, n := range p.snapshot() {
		all = append(all, n.IP)
	}
	p.mu.Lock()
	w := p.winner
	p.mu.Unlock()
	if w == "" {
		return all
	}
	out := []string{w}
	for _, ip := range all {
		if ip != w {
			out = append(out, ip)
		}
	}
	return out
}

// Winner 当前粘性赢家;失效则重新选优。
func (p *AnycastPool) Winner() string {
	p.mu.Lock()
	if w := p.winner; w != "" {
		if n, ok := p.nodes[w]; ok && n.healthy() {
			p.mu.Unlock()
			return w
		}
	}
	p.mu.Unlock()

	var best *AnycastNode
	for _, n := range p.snapshot() {
		if n.healthy() {
			best = n
			break
		}
	}
	if best == nil {
		// 首轮探测未完成:按种子序取第一个未尝试节点兜底。
		for _, n := range p.snapshot() {
			if !n.tried() {
				best = n
				break
			}
		}
	}
	p.mu.Lock()
	if best != nil {
		p.winner = best.IP
	}
	p.mu.Unlock()
	if best == nil {
		return ""
	}
	return best.IP
}

// RotateWinner 主动轮换(遇 CF 403 质询时调用,避开被标记的出口)。
func (p *AnycastPool) RotateWinner() {
	p.mu.Lock()
	if w := p.winner; w != "" {
		if n, ok := p.nodes[w]; ok {
			n.Failures++
		}
		p.winner = ""
	}
	p.mu.Unlock()
	_ = p.Winner()
}

// ReportFailure 业务真实失败回馈,比定时探测灵敏。
func (p *AnycastPool) ReportFailure(ip string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n, ok := p.nodes[ip]; ok {
		n.Failures++
	}
	if p.winner == ip {
		p.winner = ""
	}
}

// ReportSuccess 业务成功回馈,可让误判节点回到健康集合。
func (p *AnycastPool) ReportSuccess(ip string, latencyMS int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n, ok := p.nodes[ip]; ok {
		if latencyMS < 0 {
			latencyMS = 0
		}
		n.LatencyMS = latencyMS
		n.Failures = 0
		n.LastSuccess = time.Now()
	}
}

// Merge 并入新节点(L4 借壳结果等),已存在节点保留健康状态。
func (p *AnycastPool) Merge(ips []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, ip := range ips {
		if ip == "" {
			continue
		}
		if _, ok := p.nodes[ip]; !ok {
			p.nodes[ip] = &AnycastNode{IP: ip, LatencyMS: unprobed}
			p.order = append(p.order, ip)
		}
	}
}

// IsExhausted 全池均已尝试且无一健康。
func (p *AnycastPool) IsExhausted() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.nodes) == 0 {
		return false
	}
	for _, n := range p.nodes {
		if n.healthy() || !n.tried() {
			return false
		}
	}
	return true
}

// Refresh 并发(4 路)对全池做 TLS 握手健康探测。TCP Ping 会误判 CF 节点
// (泛播节点常对 ICMP/裸 TCP 无响应但 TLS 正常),必须以完整 TLS 握手为判据。
func (p *AnycastPool) Refresh(ctx context.Context) {
	p.mu.Lock()
	if p.probing || time.Since(p.lastFull) < 30*time.Second {
		p.mu.Unlock()
		return
	}
	p.probing = true
	p.lastFull = time.Now()
	ips := make([]string, 0, len(p.nodes))
	for _, ip := range p.order {
		if _, ok := p.nodes[ip]; ok {
			ips = append(ips, ip)
		}
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.probing = false
		p.mu.Unlock()
	}()

	sem := make(chan struct{}, 4) // 探测并发限流:全量并发会让延迟测量失真 8 倍
	var wg sync.WaitGroup
	p.mu.Lock()
	prober := p.prober
	p.mu.Unlock()
	for _, ip := range ips {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			latency, ok := prober(ctx, ip)
			p.mu.Lock()
			defer p.mu.Unlock()
			if n, ok2 := p.nodes[ip]; ok2 {
				if ok {
					n.LatencyMS = latency
					n.Failures = 0
					n.LastProbe = time.Now()
					n.LastSuccess = time.Now()
				} else {
					n.Failures++
					n.LastProbe = time.Now()
				}
			}
		}(ip)
	}
	wg.Wait()
}

// probeTLS 对 ip 发起一次完整 TLS 握手(SNI=目标域名),成功返回握手耗时毫秒。
func probeTLS(ctx context.Context, ip string) (int64, bool) {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return 0, false
	}
	defer conn.Close()
	start := time.Now()
	tc := &tls.Config{
		ServerName:         targetHost,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: false,
	}
	tconn := tls.Client(conn, tc)
	_ = tconn.SetDeadline(time.Now().Add(8 * time.Second))
	err = tconn.Handshake()
	_ = tconn.SetDeadline(time.Time{})
	if err != nil {
		return 0, false
	}
	return time.Since(start).Milliseconds(), true
}

// BorrowViaSystemDns L4 紧急再生:系统 DNS 解析通用 CF 域名,借其 A 记录作节点。
// 这些域名境内普遍未被污染,其 A 记录本身就是 CF 泛播 IP。
// 过滤假 IP 段(198.18.0.0/15 等)——分流工具环境会返回 fake-ip,直连必失败。
func BorrowViaSystemDns(ctx context.Context) []string {
	resolver := &net.Resolver{}
	ips := map[string]bool{}
	for _, host := range []string{targetHost, "www." + targetHost, "cdn.cloudflare.com", "www.cloudflare.com"} {
		addrs, err := resolver.LookupHost(ctx, host)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if net.ParseIP(addr) == nil {
				continue
			}
			if ip4 := net.ParseIP(addr).To4(); ip4 != nil && isUsablePublicIPv4(ip4.String()) {
				ips[addr] = true
			}
		}
	}
	out := make([]string, 0, len(ips))
	for ip := range ips {
		out = append(out, ip)
	}
	return out
}

// isUsablePublicIPv4 排除回环、私有、链路本地、组播与 198.18.0.0/15。
func isUsablePublicIPv4(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	parsed = parsed.To4()
	if parsed == nil {
		return false
	}
	switch {
	case parsed[0] == 0 || parsed[0] == 127 || parsed[0] == 10:
		return false
	case parsed[0] == 172 && parsed[1] >= 16 && parsed[1] <= 31:
		return false
	case parsed[0] == 192 && parsed[1] == 168:
		return false
	case parsed[0] == 169 && parsed[1] == 254:
		return false
	case parsed[0] == 198 && (parsed[1] == 18 || parsed[1] == 19):
		return false
	case parsed[0] >= 224:
		return false
	default:
		return true
	}
}
