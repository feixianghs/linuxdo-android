//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"log"
	"os"
	"runtime"
	"time"

	"github.com/energye/systray"
)

// runTray 启动 Windows 系统托盘:显示状态、打开控制台、退出。
// 必须在独立 OS 线程上运行消息循环。
func runTray(app *App, controlAddr string) error {
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		systray.Run(func() { onTrayReady(app, controlAddr) }, func() {})
	}()
	return nil
}

func onTrayReady(app *App, controlAddr string) {
	systray.SetIcon(trayIcon())
	systray.SetTitle("linuxdo-direct")
	systray.SetTooltip("linuxdo-direct · 免梯直连 linux.do")

	mStatus := systray.AddMenuItem("状态: 启动中…", "")
	mStatus.Disable()
	systray.AddSeparator()
	mOpen := systray.AddMenuItem("打开控制台", "在浏览器中打开网页控制台")
	mProxy := systray.AddMenuItem("设置系统代理", "把 Windows 系统代理指向本地代理")
	mClear := systray.AddMenuItem("关闭系统代理", "")
	systray.AddSeparator()
	mQuit := systray.AddMenuItem("退出", "停止代理并退出")

	url := fmt.Sprintf("http://%s", controlAddr)
	mOpen.Click(func() { _ = openURL(url) })
	mProxy.Click(func() {
		if err := SetSystemProxy(app.listenAddr); err != nil {
			log.Printf("[tray] 设置系统代理失败: %v", err)
		} else {
			systray.SetTooltip("linuxdo-direct · 系统代理已开启")
		}
	})
	mClear.Click(func() {
		if err := ClearSystemProxy(); err != nil {
			log.Printf("[tray] 关闭系统代理失败: %v", err)
		} else {
			systray.SetTooltip("linuxdo-direct · 系统代理已关闭")
		}
	})
	mQuit.Click(func() {
		app.Stop()
		systray.Quit()
		os.Exit(0)
	})

	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			direct, route, _ := app.dialer.Stats()
			src, _, _, _ := app.ech.Info()
			ca := "未安装"
			if app.CAInstalled() {
				ca = "已安装"
			}
			if route == "" {
				route = "—"
			}
			mStatus.SetTitle(fmt.Sprintf("ECH 直连 %d 次 · 出口 %s", direct, route))
			systray.SetTooltip(fmt.Sprintf("linuxdo-direct\nECH: %s\n证书: %s", src, ca))
		}
	}()
}

// trayIconBytes 供 -dump-icon 导出托盘图标文件。
func trayIconBytes() []byte { return trayIcon() }

// trayIcon 生成一个 32x32 的 ICO(Vista+ 支持 PNG 负载)。
func trayIcon() []byte {
	const size = 32
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	bg := color.RGBA{0x4f, 0x8c, 0xff, 0xff}
	fg := color.RGBA{0xff, 0xff, 0xff, 0xff}
	cx, cy := float64(size-1)/2, float64(size-1)/2
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dx, dy := float64(x)-cx, float64(y)-cy
			d := dx*dx + dy*dy
			switch {
			case d <= 14*14:
				img.Set(x, y, bg)
			case d <= 15*15:
				img.Set(x, y, color.RGBA{0x2b, 0x5f, 0xc0, 0xff})
			default:
				img.Set(x, y, color.RGBA{0, 0, 0, 0})
			}
		}
	}
	// 中间画一个白色的「L」
	for y := 10; y < 23; y++ {
		for x := 11; x < 14; x++ {
			img.Set(x, y, fg)
		}
	}
	for y := 20; y < 23; y++ {
		for x := 11; x < 21; x++ {
			img.Set(x, y, fg)
		}
	}
	var pngBuf bytes.Buffer
	_ = png.Encode(&pngBuf, img)
	data := pngBuf.Bytes()

	var ico bytes.Buffer
	// ICONDIR
	binary.Write(&ico, binary.LittleEndian, uint16(0))
	binary.Write(&ico, binary.LittleEndian, uint16(1))
	binary.Write(&ico, binary.LittleEndian, uint16(1))
	// ICONDIRENTRY
	ico.WriteByte(size)
	ico.WriteByte(size)
	ico.WriteByte(0)
	ico.WriteByte(0)
	binary.Write(&ico, binary.LittleEndian, uint16(1))
	binary.Write(&ico, binary.LittleEndian, uint16(32))
	binary.Write(&ico, binary.LittleEndian, uint32(len(data)))
	binary.Write(&ico, binary.LittleEndian, uint32(22))
	ico.Write(data)
	return ico.Bytes()
}
