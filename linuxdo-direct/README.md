# linuxdo-direct

让电脑**免梯子直连 linux.do** 的桌面代理工具。纯 Go 实现,单文件二进制。

> 移植自 [linuxdo-android](../linuxdo-android) 的免梯直连架构,并解决了桌面端的关键难点:
> **浏览器无法自行使用 ECH** —— 由本地代理终结浏览器 TLS,上游以 ECH 加密连接。

## 为什么需要它

在国内网络访问 linux.do 会遇到:

1. **DNS 污染**:系统 DNS 把 linux.do 解析到 Facebook 的 IP。
2. **SNI 阻断**:TCP 能连上 Cloudflare,但 TLS ClientHello 里的 `SNI=linux.do` 会触发连接重置(RST)。

仅做 DoH 解析只能解决第 1 点;第 2 点必须隐藏 SNI,也就是 **ECH(Encrypted ClientHello)**。

## 工作原理

```
浏览器 ──TLS(本地 CA)──> linuxdo-direct ──ECH/TLS1.3──> Cloudflare 边缘 ──> linux.do
                                  │
                                  └──ECH+DoH──> cloudflare-dns.com(拿干净 A 记录 / 刷新 ECH 配置)
```

1. **ECH 自举**:内置一份 linux.do 的 ECH 配置;Cloudflare 全站共用 ECH 密钥,因此同一份配置
   也能通过 ECH 加密访问 `cloudflare-dns.com`,从而拿到**干净的** linux.do A 记录与最新 ECH 配置。
2. **自动刷新**:启动时及每 6 小时通过上述 ECH+DoH 通道刷新 ECH 配置并持久化;服务端拒绝配置时
   自动采纳其下发的重试配置。无需重新发版。
3. **直连**:用 ECH 配置对 Cloudflare 泛播 IP 发起 TLS1.3 握手,外层 SNI 只暴露 `cloudflare-ech.com`,
   `linux.do` 被加密,不再触发 RST。节点池做健康探测、粘性赢家与故障转移。
4. **本地代理**:浏览器把 linux.do 的流量交给本地代理;代理用本地 CA 终结浏览器 TLS,再以上述 ECH
   通道连接上游。**只有 linux.do 及其子域走这条链路**,其余流量直连。

## 使用

### 1. 本地 CA(首次启动自动安装)

浏览器需要信任本地 CA,否则会提示证书错误。程序**每次启动都会检测**,只有在本机
信任库中找不到该 CA 时才自动导入一次(「当前用户 → 受信任的根证书颁发机构」),
已安装则不会重复安装,无需手动操作。

如需手动重装或排查,可以:

```powershell
.\linuxdo-direct.exe -install-ca
```

等价于把 `%APPDATA%\linuxdo-direct\ca.crt` 导入当前用户根证书库。
也可在网页控制台点「安装证书」。卸载:`certmgr.msc` 中删除 `linuxdo-direct Local CA`。

> 注意:`ca.crt` / `ca.key` 保存在**真实的** `%APPDATA%\linuxdo-direct\` 下。
> 若从某些打包/沙盒环境(如 MSIX 应用内的终端)启动,`%APPDATA%` 可能被重定向到
> 该应用的私有目录,从而生成另一套 CA;此时请用桌面快捷方式(资源管理器)启动。

### 2. 运行(推荐直接双击)

双击 `linuxdo-direct.exe`,或桌面上的快捷方式「LINUX DO 免梯直连」:

- 自动把系统代理设为 `127.0.0.1:18888`,无需输入任何命令;
- 托盘出现图标,右键可打开控制台、开关系统代理、退出;
- 退出时自动恢复启动前的系统代理设置,不会留下指向已关闭端口的死代理。

若 Chrome 在启动本程序**之前**就已经打开,它可能不会立即读取新的系统代理设置 ——
完全退出 Chrome 再打开即可。

程序已在运行时再次双击会静默退出,不会有任何弹窗;需要控制台时右键托盘图标 →
「打开控制台」。

- 代理地址:`127.0.0.1:18888`(HTTP 代理)
- 控制台:`http://127.0.0.1:18889`

### 3. 手动设置代理(可选)

程序默认已自动设置系统代理。若只想给某个浏览器配置代理,也可手动指向
`127.0.0.1:18888`,或用 SwitchyOmega 之类插件。命令行设置/关闭:

```powershell
.\linuxdo-direct.exe -set-system-proxy
```

```powershell
.\linuxdo-direct.exe -clear-system-proxy
```

### 常用参数

| 参数 | 说明 |
|:---|:---|
| `-listen 127.0.0.1:18888` | 代理监听地址 |
| `-control 127.0.0.1:18889` | 控制台监听地址 |
| `-auto-proxy` | 启动时自动设置系统代理、退出时恢复(默认开启) |
| `-open-console` | 启动后用浏览器打开控制台(默认不打开) |
| `-headless` | 不显示托盘(服务器/调试用) |
| `-install-ca` | 安装本地 CA 后退出 |
| `-ca-path` | 打印 CA 路径后退出 |
| `-set-system-proxy` / `-clear-system-proxy` | 设置/关闭 Windows 系统代理后退出 |
| `-dump-icon <路径>` | 导出托盘图标为 .ico 文件后退出 |

## 构建

```powershell
go build -ldflags "-H windowsgui" -o linuxdo-direct.exe .
```

`-H windowsgui` 生成无控制台窗口的 GUI 程序,双击即可运行;调试时可去掉该参数,
保留控制台日志。

需要 Go 1.23+(使用标准库原生 ECH:`crypto/tls.Config.EncryptedClientHelloConfigList`)。

## 测试

```powershell
go test -v
```

包含:ECH 握手、ECH 自举刷新、ECH 直连并完成 HTTP/2 请求。

## 安全说明

- 本地 CA 私钥仅保存在本机 `%APPDATA%\linuxdo-direct\ca.key`,只用于给 linux.do 签发临时证书。
- 代理只对 `linux.do` / `*.linux.do` 做 TLS 中转,其他域名的 CONNECT 是普通隧道,不经过本地 CA。
- 不收集、不上传任何数据。

## 已知限制

- 首次访问 linux.do 若遇到 Cloudflare 人机验证,由浏览器正常完成即可;此后凭据通过代理一致地发送。
- 修改系统代理时正在运行的 Chrome 不会立即生效,需完全退出后重新打开。
- 仅 Windows 支持自动设置系统代理、系统托盘与一键安装 CA。
