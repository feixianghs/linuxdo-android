package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// bootstrapECHBase64 是 linux.do 的 ECHConfigList(来自其 HTTPS DNS 记录,ech= 参数)。
//
// ECH 公钥由 Cloudflare 全站共用,因此同一份配置也可用于访问 cloudflare-dns.com 等
// CF 托管服务 —— 这正是「用 ECH 自举刷新 ECH 配置」的闭环基础。
//
// 该配置会随 Cloudflare 轮换而失效;运行时通过 ECH 加密访问 Cloudflare DoH 自动刷新,
// 并持久化到磁盘,无需重新发版。
const bootstrapECHBase64 = "AEX+DQBBAwAgACA4QtH2B9ykL2P9j9+mouIEXwoeslMXvfYV4ZjenEv3XAAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA="

// cloudflareDoHHost 是通过 ECH 访问的 Cloudflare DoH 端点域名(其 SNI 被阻断,
// 但 ECH 会把它加密,外层只暴露 cloudflare-ech.com)。
const cloudflareDoHHost = "cloudflare-dns.com"

// ECHState 持有当前生效的 ECH 配置,线程安全。
type ECHState struct {
	mu         sync.RWMutex
	list       []byte
	publicName string
	ipv4Hints  []string
	updatedAt  time.Time
	source     string
	path       string
}

func NewECHState() *ECHState {
	s := &ECHState{source: "内置引导配置", updatedAt: time.Now()}
	if b, err := base64.StdEncoding.DecodeString(bootstrapECHBase64); err == nil {
		s.list = b
	}
	if dir, err := os.UserConfigDir(); err == nil {
		s.path = filepath.Join(dir, "linuxdo-direct", "ech.bin")
	}
	s.load()
	return s
}

// List 返回当前 ECHConfigList 副本。
func (s *ECHState) List() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]byte(nil), s.list...)
}

func (s *ECHState) Hints() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.ipv4Hints...)
}

func (s *ECHState) Info() (source string, updatedAt time.Time, publicName string, size int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.source, s.updatedAt, s.publicName, len(s.list)
}

func (s *ECHState) update(list []byte, publicName string, hints []string, source string) {
	if len(list) == 0 {
		return
	}
	s.mu.Lock()
	s.list = append([]byte(nil), list...)
	if publicName != "" {
		s.publicName = publicName
	}
	if len(hints) > 0 {
		s.ipv4Hints = append([]string(nil), hints...)
	}
	s.updatedAt = time.Now()
	s.source = source
	s.mu.Unlock()
	s.save()
}

func (s *ECHState) load() {
	if s.path == "" {
		return
	}
	data, err := os.ReadFile(s.path)
	if err != nil || len(data) == 0 {
		return
	}
	// 文件格式:第一行 publicName,第二行 ipv4 逗号分隔,其余为二进制 ECHConfigList
	idx := bytes.IndexByte(data, '\n')
	if idx < 0 {
		return
	}
	pub := strings.TrimSpace(string(data[:idx]))
	rest := data[idx+1:]
	idx2 := bytes.IndexByte(rest, '\n')
	if idx2 < 0 {
		return
	}
	hintsLine := strings.TrimSpace(string(rest[:idx2]))
	list := rest[idx2+1:]
	if len(list) == 0 {
		return
	}
	var hints []string
	for _, h := range strings.Split(hintsLine, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hints = append(hints, h)
		}
	}
	s.list = list
	s.publicName = pub
	s.ipv4Hints = hints
	s.source = "磁盘缓存"
	s.updatedAt = time.Now()
}

func (s *ECHState) save() {
	if s.path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return
	}
	s.mu.RLock()
	pub := s.publicName
	hints := strings.Join(s.ipv4Hints, ",")
	list := append([]byte(nil), s.list...)
	s.mu.RUnlock()
	buf := bytes.Buffer{}
	buf.WriteString(pub + "\n" + hints + "\n")
	buf.Write(list)
	_ = os.WriteFile(s.path, buf.Bytes(), 0o600)
}

// parseHTTPSRecord 解析 HTTPS RR 的 rdata,提取 ech(key=5)与 ipv4hint(key=4)。
func parseHTTPSRecord(rdata []byte) (echList []byte, ipv4 []string, publicName string, err error) {
	if len(rdata) < 3 {
		return nil, nil, "", errors.New("https rr: too short")
	}
	// priority(2) + target name
	off := 2
	off, err = skipDNSName(rdata, off)
	if err != nil {
		return nil, nil, "", err
	}
	for off+4 <= len(rdata) {
		key := binary.BigEndian.Uint16(rdata[off : off+2])
		ln := int(binary.BigEndian.Uint16(rdata[off+2 : off+4]))
		off += 4
		if off+ln > len(rdata) {
			break
		}
		val := rdata[off : off+ln]
		off += ln
		switch key {
		case 4: // ipv4hint
			for i := 0; i+4 <= len(val); i += 4 {
				ipv4 = append(ipv4, fmt.Sprintf("%d.%d.%d.%d", val[i], val[i+1], val[i+2], val[i+3]))
			}
		case 5: // ech
			echList = append([]byte(nil), val...)
		}
	}
	if len(echList) == 0 {
		return nil, ipv4, "", errors.New("https rr: no ech parameter")
	}
	// 从 ECHConfigList 中解析 public_name(用于展示)
	publicName = parseECHPublicName(echList)
	return echList, ipv4, publicName, nil
}

func skipDNSName(b []byte, off int) (int, error) {
	for off < len(b) {
		l := int(b[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xC0 == 0xC0 {
			return off + 2, nil
		}
		off += 1 + l
	}
	return 0, errors.New("dns name: truncated")
}

// parseECHPublicName 从 ECHConfigList 中取出首个配置的 public_name(仅用于展示)。
// 结构:ECHConfigList = uint16 totalLen + ECHConfig*
// ECHConfig = version(2) + length(2) + contents
// contents = config_id(1) + kem_id(2) + public_key(2+len) + cipher_suites(2+2n)
//   - maximum_name_length(1) + public_name(1+len) + extensions(2+len)
func parseECHPublicName(list []byte) string {
	if len(list) < 4 {
		return ""
	}
	total := int(binary.BigEndian.Uint16(list[0:2]))
	if 2+total > len(list) {
		total = len(list) - 2
	}
	b := list[2 : 2+total]
	if len(b) < 4 {
		return ""
	}
	clen := int(binary.BigEndian.Uint16(b[2:4]))
	if 4+clen > len(b) {
		clen = len(b) - 4
	}
	c := b[4 : 4+clen]
	off := 0
	if off+1 > len(c) {
		return ""
	}
	off++ // config_id
	if off+2 > len(c) {
		return ""
	}
	off += 2 // kem_id
	if off+2 > len(c) {
		return ""
	}
	pkLen := int(binary.BigEndian.Uint16(c[off : off+2]))
	off += 2 + pkLen
	if off+2 > len(c) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(c[off : off+2]))
	off += 2 + csLen
	if off+1 > len(c) {
		return ""
	}
	off++ // maximum_name_length
	if off+1 > len(c) {
		return ""
	}
	nameLen := int(c[off])
	off++
	if off+nameLen > len(c) {
		return ""
	}
	return string(c[off : off+nameLen])
}

// dohOverECH 通过 ECH 加密连接访问 Cloudflare DoH,返回 DNS 应答报文。
//
// 这是自举闭环的关键:普通 TLS 连 cloudflare-dns.com 会因 SNI 被 RST,
// 但带上 ECH 配置后外层只暴露 cloudflare-ech.com,可正常建立连接。
func dohOverECH(ctx context.Context, ech *ECHState, host string, qtype uint16, timeout time.Duration) ([]byte, error) {
	query, err := buildDNSQueryType(host, qtype)
	if err != nil {
		return nil, err
	}
	cfgList := ech.List()
	if len(cfgList) == 0 {
		return nil, errors.New("ech: empty config")
	}

	// 候选 CF 边缘 IP:优先 ECH 记录里的 ipv4hint,其次内置泛播种子。
	ips := ech.Hints()
	ips = append(ips, defaultSeeds...)
	ips = append(ips, "172.66.166.61", "104.20.16.234")

	var lastErr error
	for _, ip := range ips {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		body, err := dohOne(ctx, ip, cfgList, query, timeout)
		if err == nil {
			return body, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("doh over ech: no candidates")
	}
	return nil, lastErr
}

func dohOne(ctx context.Context, ip string, cfgList, query []byte, timeout time.Duration) ([]byte, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	cfg := &tls.Config{
		ServerName:                     cloudflareDoHHost,
		MinVersion:                     tls.VersionTLS13,
		NextProtos:                     []string{"http/1.1"},
		EncryptedClientHelloConfigList: cfgList,
	}
	tc := tls.Client(raw, cfg)
	if timeout > 0 {
		_ = tc.SetDeadline(time.Now().Add(timeout))
	}
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	defer tc.Close()

	path := "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(query)
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nAccept: application/dns-message\r\nUser-Agent: linuxdo-direct/0.2\r\nConnection: close\r\n\r\n", path, cloudflareDoHHost)
	if _, err := io.WriteString(tc, req); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh: status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8192))
}

// RefreshECH 用 ECH 自举拉取 linux.do 的最新 HTTPS 记录并更新配置。
func RefreshECH(ctx context.Context, ech *ECHState) error {
	body, err := dohOverECH(ctx, ech, targetHost, 65, 10*time.Second)
	if err != nil {
		return fmt.Errorf("刷新 ECH: %w", err)
	}
	echList, hints, pub, err := parseHTTPSRecords(body)
	if err != nil {
		return fmt.Errorf("刷新 ECH: %w", err)
	}
	// 校验新配置可用:拿它做一次真实握手
	if !validateECHList(ctx, echList, hints) {
		return errors.New("刷新 ECH: 新配置握手校验失败,保留旧配置")
	}
	ech.update(echList, pub, hints, "ECH 自举刷新")
	log.Printf("[ech] 配置已刷新: publicName=%s hints=%v size=%d", pub, hints, len(echList))
	return nil
}

// parseHTTPSRecords 解析 DNS 应答报文中的全部 HTTPS 记录。
func parseHTTPSRecords(msg []byte) ([]byte, []string, string, error) {
	records, err := parseAnswers(msg)
	if err != nil {
		return nil, nil, "", err
	}
	for _, rec := range records {
		if rec.typ != 65 {
			continue
		}
		echList, hints, pub, err := parseHTTPSRecord(rec.data)
		if err == nil && len(echList) > 0 {
			return echList, hints, pub, nil
		}
	}
	return nil, nil, "", errors.New("no HTTPS record with ech")
}

// validateECHList 用新配置对若干 CF IP 做一次 ECH 握手,确认可用。
func validateECHList(ctx context.Context, list []byte, hints []string) bool {
	ips := append([]string(nil), hints...)
	ips = append(ips, defaultSeeds...)
	for _, ip := range ips {
		if ctx.Err() != nil {
			return false
		}
		d := net.Dialer{Timeout: 4 * time.Second}
		raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
		if err != nil {
			continue
		}
		cfg := &tls.Config{
			ServerName:                     targetHost,
			MinVersion:                     tls.VersionTLS13,
			NextProtos:                     []string{"h2", "http/1.1"},
			EncryptedClientHelloConfigList: list,
		}
		tc := tls.Client(raw, cfg)
		_ = tc.SetDeadline(time.Now().Add(8 * time.Second))
		err = tc.HandshakeContext(ctx)
		raw.Close()
		if err == nil {
			return true
		}
	}
	return false
}

// resolveTargetIPs 通过 ECH+DoH 获取 linux.do 的干净 A 记录。
func resolveTargetIPs(ctx context.Context, ech *ECHState) ([]string, error) {
	body, err := dohOverECH(ctx, ech, targetHost, 1, 8*time.Second)
	if err != nil {
		return nil, err
	}
	records, err := parseAnswers(body)
	if err != nil {
		return nil, err
	}
	var ips []string
	for _, rec := range records {
		if rec.typ == 1 && len(rec.data) == 4 {
			ip := fmt.Sprintf("%d.%d.%d.%d", rec.data[0], rec.data[1], rec.data[2], rec.data[3])
			if isUsablePublicIPv4(ip) {
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("no A records")
	}
	return ips, nil
}

// dnsRecord 是解析出的单条资源记录。
type dnsRecord struct {
	typ  uint16
	data []byte
}

// parseAnswers 解析 DNS 应答中的 Answer 段。
func parseAnswers(msg []byte) ([]dnsRecord, error) {
	if len(msg) < 12 {
		return nil, errors.New("dns: short")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		off, err = skipDNSName(msg, off)
		if err != nil {
			return nil, err
		}
		off += 4
	}
	out := make([]dnsRecord, 0, an)
	for i := 0; i < an; i++ {
		var err error
		off, err = skipDNSName(msg, off)
		if err != nil {
			return nil, err
		}
		if off+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdLen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdLen > len(msg) {
			break
		}
		out = append(out, dnsRecord{typ: typ, data: msg[off : off+rdLen]})
		off += rdLen
	}
	return out, nil
}
