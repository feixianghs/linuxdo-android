//go:build !windows

package main

import "log"

func runTray(app *App, controlAddr string) error {
	log.Println("[tray] 当前平台未实现托盘,请使用网页控制台")
	return nil
}

func trayIconBytes() []byte { return nil }
