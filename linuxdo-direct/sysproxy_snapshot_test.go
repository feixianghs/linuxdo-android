//go:build windows

package main

import "testing"

// TestProxySnapshotRoundTrip 验证系统代理快照/恢复逻辑(会短暂改动并还原)。
func TestProxySnapshotRoundTrip(t *testing.T) {
	orig := CaptureProxy()
	t.Logf("原始: enabled=%v server=%q", orig.Enabled, orig.Server)
	// 任何失败都尽量还原,避免测试把系统代理留在测试地址上。
	defer func() { _ = orig.Restore() }()

	const testAddr = "127.0.0.1:19999"
	if err := SetSystemProxy(testAddr); err != nil {
		t.Fatalf("SetSystemProxy: %v", err)
	}
	got := CaptureProxy()
	if !got.Enabled || got.Server != testAddr {
		t.Fatalf("设置后读取不一致: %+v", got)
	}

	if err := orig.Restore(); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	back := CaptureProxy()
	if back.Enabled != orig.Enabled || back.Server != orig.Server {
		t.Fatalf("恢复失败: 期望 %+v,实际 %+v", orig, back)
	}
	t.Logf("恢复后: enabled=%v server=%q", back.Enabled, back.Server)
}
