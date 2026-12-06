package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// ECHDialer 对目标域名执行「ECH+DoH 解析 → 泛播直连 → ECH 握手」。
//
// 与 Android 版的差异:桌面端浏览器自带 TLS 会明文暴露 SNI,因此浏览器侧必须
// 由本地代理终结 TLS(MITM),再以上述 ECH 通道连到上游。详见 mitm.go。
type ECHDialer struct {
	ech  *ECHState
	pool *AnycastPool

	mu       sync.Mutex
	cachedIP []string
	cacheExp time.Time

	statMu    sync.Mutex
	directOK  int64
	lastRoute string
	lastErr   string
}

func NewECHDialer(ech *ECHState, pool *AnycastPool) *ECHDialer {
	d := &ECHDialer{ech: ech, pool: pool}
	// 节点池探测也用 ECH,否则普通 TLS 会被 SNI 阻断误判为死节点。
	pool.SetProber(func(ctx context.Context, ip string) (int64, bool) {
		return d.probeECH(ctx, ip)
	})
	return d
}

func (d *ECHDialer) Stats() (directOK int64, lastRoute, lastErr string) {
	d.statMu.Lock()
	defer d.statMu.Unlock()
	return d.directOK, d.lastRoute, d.lastErr
}

func (d *ECHDialer) markOK(route string) {
	d.statMu.Lock()
	d.directOK++
	d.lastRoute = route
	d.lastErr = ""
	d.statMu.Unlock()
}

func (d *ECHDialer) markErr(err error) {
	d.statMu.Lock()
	if err != nil {
		d.lastErr = err.Error()
	}
	d.statMu.Unlock()
}

// TargetIPs 返回 linux.do 的可用边缘 IP:优先 ECH+DoH 的干净 A 记录,失败退回节点池。
func (d *ECHDialer) TargetIPs(ctx context.Context) []string {
	d.mu.Lock()
	if len(d.cachedIP) > 0 && time.Now().Before(d.cacheExp) {
		ips := append([]string(nil), d.cachedIP...)
		d.mu.Unlock()
		return ips
	}
	d.mu.Unlock()

	ips, err := resolveTargetIPs(ctx, d.ech)
	if err == nil && len(ips) > 0 {
		// 把 DoH 结果并入池,后续探测复用。
		d.pool.Merge(ips)
		d.mu.Lock()
		d.cachedIP = ips
		d.cacheExp = time.Now().Add(5 * time.Minute)
		d.mu.Unlock()
		return append([]string(nil), ips...)
	}
	if err != nil {
		log.Printf("[dial] ECH+DoH 解析失败,退回节点池: %v", err)
	}
	// 退回:ECH 记录中的 ipv4hint + 池内排序结果。
	out := append([]string(nil), d.ech.Hints()...)
	out = append(out, d.pool.Ordered()...)
	return dedupe(out)
}

// DialTargetTLS 建立到目标域名的 ECH TLS 连接。host 必须是目标域名或其子域。
func (d *ECHDialer) DialTargetTLS(ctx context.Context, host string) (net.Conn, string, error) {
	ips := d.TargetIPs(ctx)
	if len(ips) == 0 {
		return nil, "", errors.New("no candidate ip")
	}
	var lastErr error
	// 最多两轮:首轮若遇 ECH 拒绝会刷新配置后重试。
	for round := 0; round < 2; round++ {
		cfgList := d.ech.List()
		if len(cfgList) == 0 {
			return nil, "", errors.New("ech config empty")
		}
		for _, ip := range ips {
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			conn, err := d.dialOne(ctx, ip, host, cfgList)
			if err == nil {
				d.markOK("ech:" + ip)
				return conn, "ech:" + ip, nil
			}
			lastErr = err
			d.pool.ReportFailure(ip)
			var rej *tls.ECHRejectionError
			if errors.As(err, &rej) && len(rej.RetryConfigList) > 0 {
				log.Printf("[ech] 服务端拒绝当前配置,采纳重试配置(%d 字节)", len(rej.RetryConfigList))
				d.ech.update(rej.RetryConfigList, "", nil, "服务端重试配置")
				break // 进入下一轮,用新配置
			}
		}
	}
	d.markErr(lastErr)
	if lastErr == nil {
		lastErr = errors.New("ech dial failed")
	}
	return nil, "", lastErr
}

func (d *ECHDialer) dialOne(ctx context.Context, ip, host string, cfgList []byte) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 6 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		ServerName:                     host,
		MinVersion:                     tls.VersionTLS13,
		NextProtos:                     []string{"h2", "http/1.1"},
		EncryptedClientHelloConfigList: cfgList,
	}
	tc := tls.Client(raw, cfg)
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	_ = tc.SetDeadline(time.Time{})
	return tc, nil
}

// probeECH 用 ECH 对单个 IP 做握手探测。
func (d *ECHDialer) probeECH(ctx context.Context, ip string) (int64, bool) {
	cfgList := d.ech.List()
	if len(cfgList) == 0 {
		return 0, false
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return 0, false
	}
	defer raw.Close()
	cfg := &tls.Config{
		ServerName:                     targetHost,
		MinVersion:                     tls.VersionTLS13,
		NextProtos:                     []string{"h2", "http/1.1"},
		EncryptedClientHelloConfigList: cfgList,
	}
	tc := tls.Client(raw, cfg)
	_ = tc.SetDeadline(time.Now().Add(8 * time.Second))
	start := time.Now()
	if err := tc.HandshakeContext(ctx); err != nil {
		return 0, false
	}
	return time.Since(start).Milliseconds(), true
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// IsTarget 判断主机名是否走免梯直连通道。
func IsTarget(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == targetHost || strings.HasSuffix(host, "."+targetHost)
}

var _ = fmt.Sprintf
