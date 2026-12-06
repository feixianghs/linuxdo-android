package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// AccessLog 一条访问记录(控制台展示用,环形缓冲)。
type AccessLog struct {
	Time   time.Time `json:"time"`
	Method string    `json:"method"`
	Host   string    `json:"host"`
	Route  string    `json:"route"`
	Status int       `json:"status"`
	MS     int64     `json:"ms"`
}

const accessLogCap = 200

// App 装配所有组件。
type App struct {
	listenAddr  string
	controlAddr string

	pool   *AnycastPool
	ech    *ECHState
	dialer *ECHDialer
	ca     *CertAuthority
	mitm   *MITMProxy

	proxy   *ProxyServer
	httpSrv *http.Server

	logsMu sync.Mutex
	logs   []AccessLog

	startedAt time.Time
	reqCount  atomic.Int64

	autoProxy bool
	proxySnap ProxySnapshot

	// CA 安装状态缓存,避免状态轮询时频繁读注册表。
	caMu      sync.Mutex
	caCached  bool
	caChecked time.Time

	cancel context.CancelFunc
}

func NewApp(listenAddr, controlAddr string) (*App, error) {
	ech := NewECHState()
	pool := NewAnycastPool(defaultSeeds)
	dialer := NewECHDialer(ech, pool)

	configDir := configDir()
	ca, err := LoadOrCreateCA(configDir)
	if err != nil {
		return nil, fmt.Errorf("初始化本地 CA: %w", err)
	}
	app := &App{
		listenAddr:  listenAddr,
		controlAddr: controlAddr,
		pool:        pool,
		ech:         ech,
		dialer:      dialer,
		ca:          ca,
		startedAt:   time.Now(),
	}
	app.mitm = NewMITMProxy(ca, dialer, app.recordAccess)
	app.proxy = NewProxyServer(dialer, app.mitm, app.recordAccess)
	return app, nil
}

func configDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "linuxdo-direct")
}

func (a *App) recordAccess(method, host, route string, status int, ms int64) {
	a.reqCount.Add(1)
	entry := AccessLog{Time: time.Now(), Method: method, Host: host, Route: route, Status: status, MS: ms}
	a.logsMu.Lock()
	a.logs = append(a.logs, entry)
	if len(a.logs) > accessLogCap {
		a.logs = a.logs[len(a.logs)-accessLogCap:]
	}
	a.logsMu.Unlock()
}

func (a *App) Start() error {
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel

	go a.background(ctx)

	proxyErr := make(chan error, 1)
	go func() {
		if err := a.proxy.Run(a.listenAddr); err != nil && err != http.ErrServerClosed {
			proxyErr <- err
		}
	}()

	console := NewConsole(a)
	a.httpSrv = &http.Server{
		Addr:              a.controlAddr,
		Handler:           console.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	consoleErr := make(chan error, 1)
	go func() {
		if err := a.httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			consoleErr <- err
		}
	}()

	select {
	case err := <-proxyErr:
		return fmt.Errorf("代理服务器: %w", err)
	case err := <-consoleErr:
		return fmt.Errorf("控制台: %w", err)
	case <-time.After(1500 * time.Millisecond):
		return nil
	}
}

func (a *App) background(ctx context.Context) {
	// 启动即刷新一次 ECH 配置,并用 ECH 探测节点池。
	refreshCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	if err := RefreshECH(refreshCtx, a.ech); err != nil {
		log.Printf("[ech] 启动刷新失败(继续用内置配置): %v", err)
	}
	cancel()

	a.pool.Refresh(ctx)
	if a.pool.Winner() == "" {
		// 用 ECH+DoH 拿到的干净 IP 并入池再试一次。
		if ips, err := resolveTargetIPs(ctx, a.ech); err == nil {
			a.pool.Merge(ips)
			a.pool.Refresh(ctx)
		}
	}

	probeTick := time.NewTicker(2 * time.Minute)
	echTick := time.NewTicker(6 * time.Hour)
	defer probeTick.Stop()
	defer echTick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-probeTick.C:
			a.pool.Refresh(ctx)
		case <-echTick.C:
			rctx, rc := context.WithTimeout(ctx, 30*time.Second)
			if err := RefreshECH(rctx, a.ech); err != nil {
				log.Printf("[ech] 定时刷新失败: %v", err)
			}
			rc()
		}
	}
}

func (a *App) Stop() {
	if a.cancel != nil {
		a.cancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if a.proxy != nil {
		a.proxy.Shutdown(ctx)
	}
	if a.httpSrv != nil {
		_ = a.httpSrv.Shutdown(ctx)
	}
	// 退出时恢复启动前的系统代理,避免留下指向已关闭端口的死代理。
	if a.autoProxy {
		if cur := CaptureProxy(); cur.Enabled && cur.Server == a.listenAddr {
			if err := a.proxySnap.Restore(); err != nil {
				log.Printf("[proxy] 恢复系统代理失败: %v", err)
			}
		}
	}
}

// EnableAutoProxy 启动时自动把系统代理指向本地代理,并记录原设置供退出时恢复。
func (a *App) EnableAutoProxy() error {
	snap := CaptureProxy()
	alreadyOurs := snap.Enabled && snap.Server == a.listenAddr
	if snap.Server == a.listenAddr {
		// 上次运行时留下的设置:退出时应当关闭,而不是恢复成死代理。
		snap = ProxySnapshot{}
	}
	a.proxySnap = snap
	a.autoProxy = true
	if alreadyOurs {
		return nil
	}
	return SetSystemProxy(a.listenAddr)
}

// CAInstalled 检查本地 CA 是否已在系统信任库中(结果缓存 30 秒)。
func (a *App) CAInstalled() bool {
	a.caMu.Lock()
	defer a.caMu.Unlock()
	if time.Since(a.caChecked) < 30*time.Second {
		return a.caCached
	}
	a.caCached = caInstalledOS(a.ca.caCert)
	a.caChecked = time.Now()
	return a.caCached
}

// InstallCA 把本地 CA 安装到当前用户的根证书库(无需管理员)。
func (a *App) InstallCA() error {
	if runtime.GOOS != "windows" {
		return fmt.Errorf("当前仅支持 Windows 自动安装,请手动导入 %s", a.ca.CAPath())
	}
	cmd := runHidden("certutil", "-user", "-addstore", "-f", "Root", a.ca.CAPath())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil 失败: %v (%s)", err, string(out))
	}
	a.caMu.Lock()
	a.caChecked = time.Time{} // 失效缓存,下次状态查询重新检测
	a.caMu.Unlock()
	return nil
}

// Status 控制台状态快照。
type Status struct {
	Version     string       `json:"version"`
	ProxyAddr   string       `json:"proxyAddr"`
	UptimeSec   int64        `json:"uptimeSec"`
	GoVersion   string       `json:"goVersion"`
	OS          string       `json:"os"`
	Arch        string       `json:"arch"`
	ReqCount    int64        `json:"reqCount"`
	DirectOK    int64        `json:"directOk"`
	LastRoute   string       `json:"lastRoute"`
	LastErr     string       `json:"lastErr"`
	Nodes       []NodeStatus `json:"nodes"`
	Winner      string       `json:"winner"`
	ECHSource   string       `json:"echSource"`
	ECHUpdated  string       `json:"echUpdated"`
	ECHPublic   string       `json:"echPublicName"`
	ECHSize     int          `json:"echSize"`
	CAPath      string       `json:"caPath"`
	CASKID      string       `json:"caSkid"`
	CASerial    string       `json:"caSerial"`
	CAError     string       `json:"caError"`
	CAInstalled bool         `json:"caInstalled"`
	Logs        []AccessLog  `json:"logs"`
}

type NodeStatus struct {
	IP        string `json:"ip"`
	LatencyMS int64  `json:"latencyMs"`
	Failures  int    `json:"failures"`
	Healthy   bool   `json:"healthy"`
	Winner    bool   `json:"winner"`
}

func (a *App) Status() Status {
	directOK, lastRoute, lastErr := a.dialer.Stats()
	winner := a.pool.Winner()
	src, updated, pub, size := a.ech.Info()
	st := Status{
		Version:     "0.3.2",
		ProxyAddr:   a.listenAddr,
		UptimeSec:   int64(time.Since(a.startedAt).Seconds()),
		GoVersion:   runtime.Version(),
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		ReqCount:    a.reqCount.Load(),
		DirectOK:    directOK,
		LastRoute:   lastRoute,
		LastErr:     lastErr,
		Winner:      winner,
		ECHSource:   src,
		ECHUpdated:  updated.Format("2006-01-02 15:04:05"),
		ECHPublic:   pub,
		ECHSize:     size,
		CAPath:      a.ca.CAPath(),
		CASKID:      fmt.Sprintf("%X", a.ca.caCert.SubjectKeyId),
		CASerial:    a.ca.caCert.SerialNumber.String(),
		CAInstalled: a.CAInstalled(),
	}
	if !st.CAInstalled {
		_, st.CAError = caInstalledOSDetail(a.ca.caCert)
	}
	for _, n := range a.pool.snapshot() {
		st.Nodes = append(st.Nodes, NodeStatus{
			IP:        n.IP,
			LatencyMS: n.LatencyMS,
			Failures:  n.Failures,
			Healthy:   n.healthy(),
			Winner:    n.IP == winner,
		})
	}
	a.logsMu.Lock()
	st.Logs = append([]AccessLog(nil), a.logs...)
	a.logsMu.Unlock()
	for i, j := 0, len(st.Logs)-1; i < j; i, j = i+1, j-1 {
		st.Logs[i], st.Logs[j] = st.Logs[j], st.Logs[i]
	}
	return st
}

// openBrowser 尽力打开默认浏览器。
func openBrowser(url string) {
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = openURL(url)
	}()
}
