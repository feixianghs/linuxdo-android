//go:build windows

package main

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

const internetSettingsKeyPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// caInstalledOS 通过证书指纹在用户/机器的 Root 注册表中查找,判断 CA 是否已安装。
// 直接读注册表,不启动子进程(避免 GUI 程序下闪控制台窗口)。
func caInstalledOS(cert *x509.Certificate) bool {
	ok, _ := caInstalledOSDetail(cert)
	return ok
}

// caInstalledOSDetail 同 caInstalledOS,失败时返回注册表错误便于排查。
func caInstalledOSDetail(cert *x509.Certificate) (bool, string) {
	sum := sha1.Sum(cert.Raw)
	thumb := strings.ToUpper(hex.EncodeToString(sum[:]))
	var errs []string
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		key, err := registry.OpenKey(root, `Software\Microsoft\SystemCertificates\Root\Certificates\`+thumb, registry.QUERY_VALUE)
		if err == nil {
			_ = key.Close()
			return true, ""
		}
		errs = append(errs, err.Error())
	}
	return false, strings.Join(errs, " | ")
}

var (
	wininetDLL             = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW = wininetDLL.NewProc("InternetSetOptionW")
)

// notifyProxyChanged 通知系统代理设置已变更(浏览器会重新读取)。
func notifyProxyChanged() {
	const (
		internetOptionSettingsChanged = 39
		internetOptionRefresh         = 37
	)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

// SetSystemProxy 把 Windows 当前用户的系统代理设置为 addr。
func SetSystemProxy(addr string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, internetSettingsKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("打开 Internet Settings: %w", err)
	}
	defer k.Close()
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return fmt.Errorf("写 ProxyEnable: %w", err)
	}
	if err := k.SetStringValue("ProxyServer", addr); err != nil {
		return fmt.Errorf("写 ProxyServer: %w", err)
	}
	notifyProxyChanged()
	return nil
}

// ClearSystemProxy 关闭系统代理。
func ClearSystemProxy() error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, internetSettingsKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("打开 Internet Settings: %w", err)
	}
	defer k.Close()
	if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
		return fmt.Errorf("写 ProxyEnable: %w", err)
	}
	notifyProxyChanged()
	return nil
}

// ProxySnapshot 记录设置前的系统代理状态,退出时恢复。
type ProxySnapshot struct {
	Enabled bool
	Server  string
}

// CaptureProxy 读取当前系统代理设置。
func CaptureProxy() ProxySnapshot {
	var s ProxySnapshot
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return s
	}
	defer k.Close()
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		s.Enabled = v != 0
	}
	if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
		s.Server = v
	}
	return s
}

// Restore 恢复到快照时的系统代理设置(服务器地址也一并还原)。
func (s ProxySnapshot) Restore() error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, internetSettingsKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("打开 Internet Settings: %w", err)
	}
	defer k.Close()
	var enable uint32
	if s.Enabled && s.Server != "" {
		enable = 1
	}
	if err := k.SetDWordValue("ProxyEnable", enable); err != nil {
		return fmt.Errorf("写 ProxyEnable: %w", err)
	}
	if s.Server != "" {
		if err := k.SetStringValue("ProxyServer", s.Server); err != nil {
			return fmt.Errorf("写 ProxyServer: %w", err)
		}
	}
	notifyProxyChanged()
	return nil
}

// runHidden 以不显示控制台窗口的方式运行子进程(GUI 程序下避免闪黑框)。
func runHidden(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	return cmd
}

var (
	user32DLL       = syscall.NewLazyDLL("user32.dll")
	procMessageBoxW = user32DLL.NewProc("MessageBoxW")
)

// showMessage 弹出 Windows 消息框(GUI 构建下没有控制台,用它提示错误)。
func showMessage(title, text string) {
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(text)
	const mbIconInformation = 0x00000040
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), mbIconInformation)
}
