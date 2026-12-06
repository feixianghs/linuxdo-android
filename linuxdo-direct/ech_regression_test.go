package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// 验证内置引导配置可以完成 ECH 握手。
func TestECHHandshake(t *testing.T) {
	list, err := base64.StdEncoding.DecodeString(bootstrapECHBase64)
	if err != nil {
		t.Fatalf("decode bootstrap: %v", err)
	}
	ok := false
	for _, ip := range []string{"172.66.166.61", "104.20.16.234"} {
		raw, err := net.DialTimeout("tcp", ip+":443", 6*time.Second)
		if err != nil {
			t.Logf("%s dial: %v", ip, err)
			continue
		}
		cfg := &tls.Config{
			ServerName:                     targetHost,
			MinVersion:                     tls.VersionTLS13,
			NextProtos:                     []string{"h2", "http/1.1"},
			EncryptedClientHelloConfigList: list,
		}
		tc := tls.Client(raw, cfg)
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Logf("%s handshake: %v", ip, err)
			raw.Close()
			continue
		}
		st := tc.ConnectionState()
		t.Logf("%s OK proto=%s ech=%v", ip, st.NegotiatedProtocol, st.ECHAccepted)
		if st.ECHAccepted {
			ok = true
		}
		tc.Close()
	}
	if !ok {
		t.Fatal("no ECH handshake succeeded")
	}
}

// 验证 ECH 自举刷新:通过 ECH 访问 Cloudflare DoH 拉取最新 HTTPS 记录。
func TestRefreshECH(t *testing.T) {
	ech := NewECHState()
	ech.path = "" // 不写盘
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if err := RefreshECH(ctx, ech); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	src, _, pub, size := ech.Info()
	t.Logf("source=%s publicName=%s size=%d", src, pub, size)
	if size == 0 {
		t.Fatal("empty ech config after refresh")
	}
}

// 验证完整链路:ECH 解析 → ECH 直连 → HTTP 请求得到响应。
func TestDialAndHTTP(t *testing.T) {
	ech := NewECHState()
	ech.path = ""
	pool := NewAnycastPool(defaultSeeds)
	d := NewECHDialer(ech, pool)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			c, _, err := d.DialTargetTLS(ctx, host)
			return c, err
		},
	}
	client := &http.Client{Transport: tr, Timeout: 20 * time.Second}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://linux.do/", nil)
	req.Header.Set("User-Agent", "linuxdo-direct-test/0.2")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("http: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
	t.Logf("status=%d proto=%s body=%q", resp.StatusCode, resp.Proto, string(body))
	if resp.ProtoMajor != 2 {
		t.Logf("warning: negotiated %s", resp.Proto)
	}
	if resp.StatusCode == 0 {
		t.Fatal("no status")
	}
}
