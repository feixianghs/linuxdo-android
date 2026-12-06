package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"
)

// ProxyServer 本地 HTTP 代理:
//   - 目标域名(linux.do 及子域)的 HTTPS CONNECT:交给 MITM,上游走 ECH
//   - 其余域名的 CONNECT:普通隧道,浏览器自己做 TLS(直连)
//   - 目标域名的明文 HTTP:重定向到 HTTPS
//   - 其余明文 HTTP:按需转发(系统直连)
type ProxyServer struct {
	dialer *ECHDialer
	mitm   *MITMProxy
	server *http.Server
	ln     net.Listener
	access func(method, host, route string, status int, ms int64)
}

func NewProxyServer(dialer *ECHDialer, mitm *MITMProxy, access func(method, host, route string, status int, ms int64)) *ProxyServer {
	return &ProxyServer{dialer: dialer, mitm: mitm, access: access}
}

func (p *ProxyServer) Run(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	p.ln = ln
	p.server = &http.Server{
		Handler:           http.HandlerFunc(p.serve),
		ReadHeaderTimeout: 20 * time.Second,
	}
	return p.server.Serve(ln)
}

func (p *ProxyServer) Shutdown(ctx context.Context) {
	if p.server != nil {
		_ = p.server.Shutdown(ctx)
	}
}

func (p *ProxyServer) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlain(w, r)
}

func (p *ProxyServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
		port = "443"
	}
	if IsTarget(host) && port == "443" {
		p.mitm.HandleConnect(w, r)
		return
	}
	p.tunnel(w, r, host, port)
}

// tunnel 普通 CONNECT 隧道(非目标域名)。
func (p *ProxyServer) tunnel(w http.ResponseWriter, r *http.Request, host, port string) {
	start := time.Now()
	d := net.Dialer{Timeout: 10 * time.Second}
	upConn, err := d.DialContext(r.Context(), "tcp", net.JoinHostPort(host, port))
	if err != nil {
		p.log(r.Method, host, "direct", 0, time.Since(start))
		http.Error(w, "connect failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		upConn.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		upConn.Close()
		return
	}
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		clientConn.Close()
		upConn.Close()
		return
	}
	p.log(r.Method, host, "direct", 200, time.Since(start))
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upConn, clientConn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(clientConn, upConn); done <- struct{}{} }()
	<-done
	clientConn.Close()
	upConn.Close()
	<-done
}

func (p *ProxyServer) handlePlain(w http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() {
		http.Error(w, "only proxy requests supported", http.StatusNotImplemented)
		return
	}
	host := r.URL.Hostname()
	if IsTarget(host) {
		// 目标站点强制 HTTPS,直接重定向,避免明文 Host 被中间设备阻断。
		target := "https://" + r.URL.Host + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusMovedPermanently)
		return
	}
	start := time.Now()
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Host = ""
	for k := range outReq.Header {
		if http.CanonicalHeaderKey(k) == "Proxy-Connection" {
			outReq.Header.Del(k)
		}
	}
	tr := &http.Transport{
		Proxy:             nil,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		p.log(r.Method, host, "direct", 0, time.Since(start))
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	p.log(r.Method, host, "direct", resp.StatusCode, time.Since(start))
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *ProxyServer) log(method, host, route string, status int, d time.Duration) {
	if p.access != nil {
		p.access(method, host, route, status, d.Milliseconds())
	}
}

var _ = fmt.Sprintf
var _ = log.Printf
