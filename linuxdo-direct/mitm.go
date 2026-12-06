package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CertAuthority 生成本地根 CA,并按需签发目标域名的叶子证书。
// 浏览器侧 TLS 由它终结;上游走 ECH,浏览器无需知道 ECH 的存在。
type CertAuthority struct {
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	caPEM    []byte
	certPath string
	mu       sync.Mutex
	cache    map[string]*tls.Certificate
}

// LoadOrCreateCA 从磁盘加载或新建 CA。
func LoadOrCreateCA(dir string) (*CertAuthority, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	ca := &CertAuthority{certPath: certPath, cache: map[string]*tls.Certificate{}}

	certPEM, cerr := os.ReadFile(certPath)
	keyPEM, kerr := os.ReadFile(keyPath)
	if cerr == nil && kerr == nil {
		certBlock, _ := pem.Decode(certPEM)
		keyBlock, _ := pem.Decode(keyPEM)
		if certBlock != nil && keyBlock != nil {
			cert, err1 := x509.ParseCertificate(certBlock.Bytes)
			key, err2 := x509.ParseECPrivateKey(keyBlock.Bytes)
			if err1 == nil && err2 == nil && cert.NotAfter.After(time.Now().Add(24*time.Hour)) {
				ca.caCert, ca.caKey, ca.caPEM = cert, key, certPEM
				st, _ := os.Stat(certPath)
				wd, _ := os.Getwd()
				log.Printf("[mitm] 已加载本地根 CA: %s SKID=%X serial=%s", certPath, cert.SubjectKeyId, cert.SerialNumber)
				if st != nil {
					log.Printf("[mitm] ca.crt stat: size=%d mtime=%s; cwd=%s USERPROFILE=%s APPDATA=%s",
						st.Size(), st.ModTime().Format(time.RFC3339Nano), wd,
						os.Getenv("USERPROFILE"), os.Getenv("APPDATA"))
				}
				return ca, nil
			}
			log.Printf("[mitm] 本地 CA 不可用,将重新生成: certErr=%v keyErr=%v notAfter=%v", err1, err2, func() any {
				if cert != nil {
					return cert.NotAfter
				}
				return "nil"
			}())
		} else {
			log.Printf("[mitm] CA 文件解析失败,将重新生成: certPEM=%v keyPEM=%v", certBlock != nil, keyBlock != nil)
		}
	}

	// 新建 CA
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "linuxdo-direct Local CA", Organization: []string{"linuxdo-direct"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	ca.caCert, ca.caKey, ca.caPEM = cert, key, certPEM
	log.Printf("[mitm] 已生成本地根 CA: %s", certPath)
	return ca, nil
}

func (ca *CertAuthority) CAPath() string { return ca.certPath }

// LeafFor 为目标域名签发(或复用缓存的)叶子证书。
func (ca *CertAuthority) LeafFor(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c, ok := ca.cache[host]; ok {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
		tmpl.DNSNames = nil
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.caCert, &key.PublicKey, ca.caKey)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ca.cache[host] = cert
	return cert, nil
}

// oneConnListener 让 http.Serve 只服务一条已完成 TLS 握手的连接。
type oneConnListener struct {
	conn net.Conn
	done chan struct{}
	once sync.Once
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{conn: c, done: make(chan struct{})}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c == nil {
		<-l.done
		return nil, io.EOF
	}
	return c, nil
}

func (l *oneConnListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

// MITMProxy 处理目标域名的 CONNECT:本地终结 TLS,上游走 ECH。
type MITMProxy struct {
	ca       *CertAuthority
	dialer   *ECHDialer
	upstream *http.Transport
	access   func(method, host, route string, status int, ms int64)
}

func NewMITMProxy(ca *CertAuthority, dialer *ECHDialer, access func(method, host, route string, status int, ms int64)) *MITMProxy {
	m := &MITMProxy{ca: ca, dialer: dialer, access: access}
	m.upstream = &http.Transport{
		Proxy:               nil,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        32,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		DisableCompression:  true,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
			}
			conn, _, err := dialer.DialTargetTLS(ctx, host)
			return conn, err
		},
	}
	return m
}

// HandleConnect 接管一个目标域名的 CONNECT 隧道。
func (m *MITMProxy) HandleConnect(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	// 告知浏览器隧道建立成功
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		clientConn.Close()
		return
	}
	leaf, err := m.ca.LeafFor(host)
	if err != nil {
		log.Printf("[mitm] 签发证书失败 %s: %v", host, err)
		clientConn.Close()
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		log.Printf("[mitm] 浏览器侧握手失败 %s: %v", host, err)
		clientConn.Close()
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	log.Printf("[mitm] 已终结 %s 的浏览器 TLS,上游走 ECH", host)

	srv := &http.Server{
		Handler:           http.HandlerFunc(m.serveHTTP),
		ReadHeaderTimeout: 20 * time.Second,
	}
	_ = srv.Serve(newOneConnListener(tlsConn))
	_ = tlsConn.Close()
}

func (m *MITMProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		m.proxyWebSocket(w, r)
		return
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.URL.Scheme = "https"
	outReq.URL.Host = r.Host
	outReq.Host = r.Host
	removeHopByHop(outReq.Header)
	resp, err := m.upstream.RoundTrip(outReq)
	if err != nil {
		m.log(r.Method, r.Host, "ech", 0, time.Since(start))
		http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	m.log(r.Method, r.Host, "ech", resp.StatusCode, time.Since(start))
	removeHopByHop(resp.Header)
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// proxyWebSocket 支持 Discourse MessageBus 等 WebSocket 连接。
func (m *MITMProxy) proxyWebSocket(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	upConn, _, err := m.dialer.DialTargetTLS(r.Context(), r.Host)
	if err != nil {
		m.log(r.Method, r.Host, "ech-ws", 0, time.Since(start))
		clientConn.Close()
		return
	}
	if err := r.Write(upConn); err != nil {
		clientConn.Close()
		upConn.Close()
		return
	}
	m.log(r.Method, r.Host, "ech-ws", 101, time.Since(start))
	// 双向透传(含上游的 101 响应)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upConn, clientConn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(clientConn, upConn); done <- struct{}{} }()
	<-done
	clientConn.Close()
	upConn.Close()
	<-done
}

func (m *MITMProxy) log(method, host, route string, status int, d time.Duration) {
	if m.access != nil {
		m.access(method, host, route, status, d.Milliseconds())
	}
}

func removeHopByHop(h http.Header) {
	for _, k := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(k)
	}
}

var _ = fmt.Sprintf
