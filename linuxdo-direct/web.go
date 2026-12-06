package main

// consoleHTML 内嵌控制台页面。
const consoleHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>linuxdo-direct 控制台</title>
<style>
  :root { color-scheme: light dark; --bg:#0f1115; --card:#181b21; --txt:#e8eaf0; --dim:#8b93a7; --acc:#4f8cff; --ok:#3ecf8e; --bad:#ff5c5c; --line:#262b35; --warn:#f0b429; }
  @media (prefers-color-scheme: light) { :root { --bg:#f5f6f8; --card:#ffffff; --txt:#1a1d24; --dim:#6a7180; --line:#e3e6ec; } }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--txt); font:14px/1.5 system-ui,"Segoe UI",sans-serif; }
  header { padding:22px 24px 10px; }
  h1 { margin:0; font-size:20px; }
  .sub { color:var(--dim); margin-top:4px; }
  .wrap { max-width:1000px; margin:0 auto; padding:0 16px 48px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:10px; margin:16px 0; }
  .stat { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:12px 14px; }
  .stat .k { color:var(--dim); font-size:12px; }
  .stat .v { font-size:18px; font-weight:600; margin-top:3px; word-break:break-all; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px 16px; margin:12px 0; }
  .card h2 { margin:0 0 10px; font-size:15px; }
  button { background:var(--acc); color:#fff; border:0; border-radius:8px; padding:8px 14px; font-size:13px; cursor:pointer; margin:0 8px 8px 0; }
  button.ghost { background:transparent; border:1px solid var(--line); color:var(--txt); }
  button.warn { background:var(--warn); color:#221a00; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th,td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--line); }
  th { color:var(--dim); font-weight:500; }
  .ok { color:var(--ok); } .bad { color:var(--bad); } .warnc { color:var(--warn); }
  .tag { display:inline-block; padding:1px 8px; border-radius:99px; font-size:12px; background:var(--line); }
  .tag.win { background:var(--acc); color:#fff; }
  .tag.bad { background:rgba(255,92,92,.18); color:var(--bad); }
  .tag.ok { background:rgba(62,207,142,.16); color:var(--ok); }
  code { background:var(--line); padding:2px 6px; border-radius:6px; font-size:12px; word-break:break-all; }
  .log { max-height:280px; overflow:auto; font-family:ui-monospace,Consolas,monospace; font-size:12px; }
  .row { display:flex; gap:18px; flex-wrap:wrap; }
  .row > div { min-width:200px; }
  .hint { color:var(--dim); font-size:12px; margin-top:6px; }
</style>
</head>
<body>
<header><div class="wrap">
  <h1>linuxdo-direct</h1>
  <div class="sub">免梯直连 linux.do · ECH 加密 SNI + Cloudflare DoH + Anycast 直连</div>
</div></header>
<div class="wrap">

  <div class="card" id="setupCard">
    <h2>使用方法</h2>
    <div class="row">
      <div>
        <div class="k" style="color:var(--dim);font-size:12px">浏览器 / 系统代理(HTTP)</div>
        <div style="margin-top:4px"><code id="proxyAddr">…</code></div>
      </div>
      <div>
        <div class="k" style="color:var(--dim);font-size:12px">本地 CA 证书</div>
        <div style="margin-top:4px" id="caState">…</div>
      </div>
    </div>
    <div style="margin-top:12px">
      <button id="btnInstallCA" onclick="installCA()">安装证书</button>
      <button class="ghost" onclick="refreshECH()">刷新 ECH 配置</button>
      <button class="ghost" onclick="rotate()">轮换出口节点</button>
      <button class="ghost" onclick="probe()">立即测速</button>
      <button class="warn" onclick="quitApp()">退出程序</button>
    </div>
    <div class="hint">首次使用需安装本地 CA(仅当前用户,可随时在 certmgr 中删除)。代理只对 linux.do 及其子域做 TLS 中转,其余流量直连。</div>
  </div>

  <div class="grid" id="stats"></div>

  <div class="card">
    <h2>ECH 配置</h2>
    <div class="row">
      <div><div style="color:var(--dim);font-size:12px">来源</div><div id="echSource">—</div></div>
      <div><div style="color:var(--dim);font-size:12px">更新时间</div><div id="echUpdated">—</div></div>
      <div><div style="color:var(--dim);font-size:12px">公网名</div><div id="echPublic">—</div></div>
      <div><div style="color:var(--dim);font-size:12px">大小</div><div id="echSize">—</div></div>
    </div>
    <details style="margin-top:12px">
      <summary class="hint" style="cursor:pointer">手动设置 ECH 配置(配置失效时用)</summary>
      <div style="margin-top:8px">
        <input id="echInput" placeholder="粘贴 base64 ECHConfigList" style="width:100%;padding:8px;border-radius:8px;border:1px solid var(--line);background:transparent;color:var(--txt)">
        <button class="ghost" style="margin-top:8px" onclick="setECH()">应用并校验</button>
      </div>
    </details>
  </div>

  <div class="card">
    <h2>节点池</h2>
    <table><thead><tr><th>IP</th><th>延迟</th><th>失败</th><th>状态</th></tr></thead><tbody id="nodes"></tbody></table>
  </div>

  <div class="card">
    <h2>访问日志(最新在前)</h2>
    <div class="log" id="logs">加载中…</div>
  </div>
</div>
<script>
let proxyAddrText = '';
async function refresh() {
  try {
    const s = await (await fetch('/api/status')).json();
    document.getElementById('proxyAddr').textContent = s.proxyAddr || (location.hostname + ':18888');
    const ca = document.getElementById('caState');
    if (s.caInstalled) { ca.innerHTML = '<span class="tag ok">已安装</span>'; document.getElementById('btnInstallCA').style.display='none'; }
    else { ca.innerHTML = '<span class="tag bad">未安装</span> <span class="hint">'+s.caPath+'</span>'; document.getElementById('btnInstallCA').style.display='inline-block'; }
    const fmt = n => n>=3600 ? Math.floor(n/3600)+'h'+Math.floor(n%3600/60)+'m' : (n>=60 ? Math.floor(n/60)+'m'+(n%60)+'s' : n+'s');
    const stat = (k,v) => '<div class="stat"><div class="k">'+k+'</div><div class="v">'+v+'</div></div>';
    document.getElementById('stats').innerHTML = [
      stat('运行时长', fmt(s.uptimeSec)),
      stat('请求总数', s.reqCount),
      stat('ECH 直连成功', s.directOk),
      stat('当前出口', s.winner || '—'),
      stat('最近路由', s.lastRoute || '—'),
      stat('最近错误', s.lastErr ? '<span class="bad">'+s.lastErr.slice(0,40)+'</span>' : '<span class="ok">无</span>'),
    ].join('');
    document.getElementById('echSource').textContent = s.echSource || '—';
    document.getElementById('echUpdated').textContent = s.echUpdated || '—';
    document.getElementById('echPublic').textContent = s.echPublicName || '—';
    document.getElementById('echSize').textContent = (s.echSize||0) + ' 字节';
    document.getElementById('nodes').innerHTML = s.nodes.map(n =>
      '<tr><td><code>'+n.ip+'</code> '+(n.winner?'<span class="tag win">赢家</span>':'')+'</td>'+
      '<td>'+(n.latencyMs>=0?n.latencyMs+' ms':'未探测')+'</td><td>'+n.failures+'</td>'+
      '<td>'+(n.healthy?'<span class="ok">健康</span>':(n.latencyMs>=0?'<span class="bad">异常</span>':'<span class="tag">待测</span>'))+'</td></tr>'
    ).join('');
    document.getElementById('logs').innerHTML = s.logs.length ? s.logs.map(l =>
      '<div>'+l.time.replace('T',' ').slice(5,19)+'  '+l.method.padEnd(7)+' '+l.host.padEnd(24)+
      ' <span class="'+(l.status>=200&&l.status<400?'ok':'bad')+'">'+(l.status||'ERR')+'</span> '+
      l.route+' '+l.ms+'ms</div>').join('') : '暂无记录';
  } catch(e) { console.error(e); }
}
async function rotate(){ await fetch('/api/rotate',{method:'POST'}); refresh(); }
async function probe(){ await fetch('/api/probe',{method:'POST'}); setTimeout(refresh,3000); }
async function installCA(){
  const r = await (await fetch('/api/install-ca',{method:'POST'})).json();
  if(!r.ok) alert('安装失败: '+(r.error||'未知错误'));
  refresh();
}
async function setECH(){
  const v = document.getElementById('echInput').value.trim();
  if(!v){ alert('请先粘贴 ECH 配置'); return; }
  const r = await (await fetch('/api/set-ech',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({config:v})})).json();
  if(!r.ok){ alert('应用失败: '+(r.error||'未知错误')); return; }
  alert('已应用并通过握手校验'); refresh();
}
async function refreshECH(){
  const btn = event.target; btn.disabled=true; btn.textContent='刷新中…';
  const r = await (await fetch('/api/refresh-ech',{method:'POST'})).json();
  btn.disabled=false; btn.textContent='刷新 ECH 配置';
  if(!r.ok) alert('刷新失败: '+(r.error||'未知错误'));
  refresh();
}
async function quitApp(){
  if(!confirm('确定退出 linuxdo-direct 吗?退出后会恢复原来的系统代理设置。')) return;
  await fetch('/api/quit',{method:'POST'});
  document.body.innerHTML = '<div style="padding:60px;text-align:center;color:var(--dim)">程序已退出,可以关闭此页面。</div>';
}
refresh(); setInterval(refresh, 5000);
</script>
</body>
</html>`
