// linuxdo-direct:让电脑免梯子直连 linux.do 的本地代理工具。
//
// 移植并扩展 linuxdo-android 的免梯直连架构:
//   - ECH(Encrypted ClientHello)隐藏真实 SNI,绕过针对 linux.do 的 SNI 阻断
//   - DoH(RFC 8484)解析:用 ECH 加密访问 Cloudflare DoH,拿到干净的 A 记录与 ECH 配置
//   - Cloudflare Anycast 泛播直连 + 粘性赢家(出口 IP 稳定)
//   - 本地 HTTP 代理:对目标域名做 TLS 中间人(本地 CA),上游走 ECH
//   - 网页控制台 + 系统托盘
//
// 正常使用直接双击 exe:自动设置系统代理、显示托盘图标,退出时恢复原代理设置。
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:18888", "本地代理监听地址")
	controlAddr := flag.String("control", "127.0.0.1:18889", "网页控制台监听地址")
	headless := flag.Bool("headless", false, "不显示托盘(服务器/调试用)")
	autoProxy := flag.Bool("auto-proxy", true, "启动时自动设置系统代理,退出时恢复原设置")
	openConsole := flag.Bool("open-console", false, "启动后用浏览器打开控制台")
	dumpIcon := flag.String("dump-icon", "", "把托盘图标导出为 .ico 文件后退出")
	installCA := flag.Bool("install-ca", false, "把本地 CA 安装到当前用户的根证书库后退出")
	printCA := flag.Bool("ca-path", false, "打印本地 CA 路径后退出")
	setProxy := flag.Bool("set-system-proxy", false, "把 Windows 系统代理设为本地代理后退出")
	clearProxy := flag.Bool("clear-system-proxy", false, "关闭 Windows 系统代理后退出")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	// GUI 构建没有控制台,把日志同时写入配置文件目录,便于排查。
	_ = os.MkdirAll(configDir(), 0o755)
	if f, err := os.OpenFile(filepath.Join(configDir(), "linuxdo-direct.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		defer f.Close()
		// 文件放前面:GUI 构建下 os.Stderr 可能无效,避免 MultiWriter 提前中断。
		log.SetOutput(io.MultiWriter(f, os.Stderr))
	}

	if *dumpIcon != "" {
		data := trayIconBytes()
		if len(data) == 0 {
			fatal("当前平台没有内置托盘图标")
		}
		if err := os.WriteFile(*dumpIcon, data, 0o644); err != nil {
			fatal("导出图标失败: %v", err)
		}
		return
	}

	app, err := NewApp(*listenAddr, *controlAddr)
	if err != nil {
		fatal("初始化失败: %v", err)
	}
	log.Printf("[startup] configDir=%s ca=%s SKID=%X serial=%s", configDir(), app.ca.CAPath(), app.ca.caCert.SubjectKeyId, app.ca.caCert.SerialNumber)

	if *printCA {
		fmt.Println(app.ca.CAPath())
		return
	}
	if *installCA {
		if err := app.InstallCA(); err != nil {
			fatal("安装 CA 失败: %v", err)
		}
		fmt.Printf("已安装本地 CA 到当前用户根证书库: %s\n", app.ca.CAPath())
		return
	}
	if *setProxy {
		if err := SetSystemProxy(*listenAddr); err != nil {
			fatal("设置系统代理失败: %v", err)
		}
		fmt.Printf("已将系统代理设为 %s\n", *listenAddr)
		return
	}
	if *clearProxy {
		if err := ClearSystemProxy(); err != nil {
			fatal("关闭系统代理失败: %v", err)
		}
		fmt.Println("已关闭系统代理")
		return
	}

	if err := app.Start(); err != nil {
		if instanceRunning(*controlAddr) {
			// 已在运行:静默退出,不弹窗、不打扰;需要控制台请用托盘菜单。
			return
		}
		fatal("启动失败: %v", err)
	}
	defer app.Stop()

	if *autoProxy {
		if err := app.EnableAutoProxy(); err != nil {
			log.Printf("[proxy] 自动设置系统代理失败: %v", err)
		}
	}

	// 启动时若本地 CA 尚未被信任,自动安装一次(当前用户,无需管理员),
	// 避免用户每次启动都要手动点"安装证书"。
	if !app.CAInstalled() {
		if err := app.InstallCA(); err != nil {
			log.Printf("[ca] 自动安装本地 CA 失败: %v", err)
		} else {
			log.Printf("[ca] 已自动安装本地 CA: %s", app.ca.CAPath())
		}
	}

	fmt.Printf("linuxdo-direct 已启动\n")
	fmt.Printf("  代理地址:  http://%s   (浏览器/系统代理设为该地址)\n", *listenAddr)
	fmt.Printf("  控制台:    http://%s\n", *controlAddr)
	fmt.Printf("  本地 CA:   %s\n", app.ca.CAPath())
	if !app.CAInstalled() {
		fmt.Printf("  ⚠ 本地 CA 尚未安装,浏览器访问会提示证书错误。\n")
		fmt.Printf("    运行一次: linuxdo-direct.exe -install-ca   (或点控制台的“安装证书”按钮)\n")
	}
	if !*headless {
		startTray(app, *controlAddr)
		if *openConsole {
			openBrowser(fmt.Sprintf("http://%s", *controlAddr))
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("收到退出信号,正在停止…")
}

// fatal 记录错误并弹窗提示(GUI 构建下没有控制台窗口)。
func fatal(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	log.Print(msg)
	showMessage("linuxdo-direct", msg)
	os.Exit(1)
}

// instanceRunning 判断控制台端口是否已有实例在监听(双击重复启动时提示)。
func instanceRunning(controlAddr string) bool {
	c, err := net.DialTimeout("tcp", controlAddr, 800*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}
