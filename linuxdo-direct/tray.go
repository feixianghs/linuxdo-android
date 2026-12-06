package main

import (
	"log"
	"runtime"
)

// startTray 启动系统托盘(仅 Windows 首期实现,其他平台降级为纯控制台)。
// 托盘能力:显示运行状态、打开控制台、退出程序。
func startTray(app *App, controlAddr string) {
	if runtime.GOOS != "windows" {
		log.Println("[tray] 非 Windows 平台,跳过托盘(可用网页控制台)")
		return
	}
	if err := runTray(app, controlAddr); err != nil {
		log.Printf("[tray] 托盘启动失败(不影响代理): %v", err)
	}
}
