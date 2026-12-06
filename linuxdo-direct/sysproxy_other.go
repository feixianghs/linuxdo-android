//go:build !windows

package main

import (
	"crypto/x509"
	"fmt"
	"log"
	"os/exec"
)

// SetSystemProxy 仅 Windows 支持自动设置;其他平台请手动配置代理。
func SetSystemProxy(addr string) error {
	return fmt.Errorf("当前平台不支持自动设置系统代理,请手动把代理设为 %s", addr)
}

func ClearSystemProxy() error {
	return fmt.Errorf("当前平台不支持自动设置系统代理")
}

func notifyProxyChanged() {}

// ProxySnapshot 其他平台不支持系统代理,占位以保持跨平台编译。
type ProxySnapshot struct {
	Enabled bool
	Server  string
}

func CaptureProxy() ProxySnapshot { return ProxySnapshot{} }

func (s ProxySnapshot) Restore() error { return nil }

// showMessage 非 Windows 平台输出到日志。
func showMessage(title, text string) {
	log.Printf("[%s] %s", title, text)
}

// runHidden 其他平台直接执行。
func runHidden(name string, args ...string) *exec.Cmd {
	return exec.Command(name, args...)
}

// caInstalledOS 非 Windows 平台通过系统证书池的 Subject 比对。
func caInstalledOS(cert *x509.Certificate) bool {
	ok, _ := caInstalledOSDetail(cert)
	return ok
}

func caInstalledOSDetail(cert *x509.Certificate) (bool, string) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		return false, err.Error()
	}
	for _, s := range pool.Subjects() {
		if string(s) == string(cert.RawSubject) {
			return true, ""
		}
	}
	return false, ""
}
