/* aiproxy 控制台前端 — 原生 JS，无构建。仿 Clash Verge Rev 布局：首页 / 代理 / 订阅 / 连接 / 规则 / 日志 / 设置 */
'use strict';
const NOSSE = /[?&]nosse=1/.test(location.search);   // 无头截图 / DOM 校验模式：不建 SSE，页面静默轮询
const CSRF_TOKEN = ((document.querySelector('meta[name="aiproxy-token"]') || {}).content) || '';
function reqHeaders(withToken, extra) {
  const h = Object.assign({ 'X-AIProxy-Request': '1' }, extra || {});
  if (withToken && CSRF_TOKEN) h['X-AIProxy-Token'] = CSRF_TOKEN;
  return h;
}

const PREF = { logLevel: 'aiproxy.logLevel', connSort: 'aiproxy.connSort', showDead: 'aiproxy.showDead' };
function prefGet(k, d) { try { const v = localStorage.getItem(PREF[k]); return v === null || v === undefined ? d : v; } catch (e) { return d; } }
function prefSet(k, v) { try { localStorage.setItem(PREF[k], String(v)); } catch (e) { /* 隐私模式禁写：忽略 */ } }

/* 自更新信息归一化：后端 latest_release() 只给 {has_new, data:{version,size}, t}，
   /api/version 又包一层 latest，历史上前端却读 ver/size/checked，导致永远显示「未检查」。 */
function updateInfo(u) {
  const src = (u && (u.latest || u.update)) || u || {};
  const d = (src && src.data) || {};
  return {
    hasNew: !!(src.has_new || (u && u.has_new)),
    ver: d.version || src.ver || '',
    size: d.size || src.size || 0,
    err: src.err || '',
    checked: d.version != null || src.checked === true || !!src.t,
  };
}

const UI = {
  page: 'home', status: null, groups: [], nodes: [], mode: 'rule', curJob: null, lastJob: null,
  traffic: [], sse: null, sseTry: 0, logSse: null, logLevel: prefGet('logLevel', 'info'), logLines: [], logAuto: true,
  logSource: 'core', logTimer: null,
  logPaused: false, logFilter: '', offline: false, offlineMsg: '',
  closed: {}, filter: '', showDead: prefGet('showDead', '1') !== '0', connFilter: '', ruleFilter: '', conns: null, rules: null,
  env: null, manifest: null, homeSig: '', testsSig: '', dnsCheck: null, dnsCheckStamp: 0, connSort: prefGet('connSort', 'down'), ruleEditMode: false, customOpen: false,
};
const TITLES = {
  home: ['首页', '状态总览'], proxies: ['代理', '策略组与节点'], profiles: ['订阅', '订阅源与节点仓库'],
  connections: ['连接', '经过内核的连接'], rules: ['规则', '分流规则'], logs: ['日志', '内核实时日志'],
  tests: ['测试', 'AI 可用性 / 外网验证 / 节点延迟'], settings: ['设置', '端口 / 看门狗 / 系统'],
};
const OPNAME = {
  start: '启动', stop: '停止', restart: '重启', test: '智能优选', check: '连通检查', reload: '重载配置', subupdate: '更新订阅',
  subadd: '添加订阅', subrm: '删除订阅', subtoggle: '切换订阅', rules: '应用规则', pin: '固定节点', delay: '延迟测速', watchdog: '看门狗',
  update: '应用更新', pack: '打包', customadd: '添加自建节点',
};
const TYPES = { Selector: '手动选择', URLTest: '自动测速', Fallback: '故障切换', LoadBalance: '负载均衡', Relay: '链式', Direct: '直连', Reject: '拦截' };
const BUILTIN = new Set(['GLOBAL', 'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE']);   // 内核内置策略组，不在代理页显示

const $ = (s, r) => (r || document).querySelector(s);
const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtB = n => { n = Number(n) || 0; if (n < 1024) return n.toFixed(0) + ' B'; if (n < 1048576) return (n / 1024).toFixed(1) + ' KB'; if (n < 1073741824) return (n / 1048576).toFixed(2) + ' MB'; return (n / 1073741824).toFixed(2) + ' GB'; };
const fmtRate = n => fmtB(n) + '/s';
const fmtMs = d => (d > 0 ? Math.round(d) : '超时');
const fmtDur = s => { s = Math.max(0, Math.floor(Number(s) || 0)); if (s < 60) return s + ' 秒'; if (s < 3600) return Math.floor(s / 60) + ' 分 ' + (s % 60) + ' 秒'; if (s < 86400) return Math.floor(s / 3600) + ' 小时 ' + Math.floor(s % 3600 / 60) + ' 分'; return Math.floor(s / 86400) + ' 天 ' + Math.floor(s % 86400 / 3600) + ' 小时'; };
const fmtEvery = s => { s = Math.floor(Number(s) || 0); if (s >= 60 && s % 60 === 0) return (s / 60) + ' 分钟'; if (s >= 60) return Math.floor(s / 60) + ' 分 ' + (s % 60) + ' 秒'; return s + ' 秒'; };
/* 全局「X 前」统一走 fmtAgo：秒数一律取整，>60 秒显示「X 分 Y 秒」，>1 小时「X 小时 Y 分」 */
const fmtAgo = ts => { const t = Number(ts); if (!t) return '—'; const d = Math.floor(Date.now() / 1000 - t); if (!isFinite(d) || d < 0 || d > 1e9) return '—'; if (d < 5) return '刚刚'; return fmtDur(d) + '前'; };
const ago = fmtAgo;
const durSince = ts => { const t = typeof ts === 'number' ? ts : Date.parse(ts); if (!t || !isFinite(t)) return '—'; const d = (Date.now() - t) / 1000; if (d < 0 || d > 1e9) return '—'; return fmtDur(d); };
const dlClass = n => !n.alive ? 'x' : (!n.delay ? 'x' : n.delay <= 300 ? 'g' : n.delay <= 800 ? 'y' : 'r');
const dlText = n => !n.alive || !n.delay ? '×' : n.delay;

/* 日志级别语义与 mihomo 一致：trace < debug < info < warning < error；选某级 = 显示该级及以上 */
const LV = { trace: 0, debug: 1, info: 2, warning: 3, error: 4, fatal: 4 };
const LV_NAME = { trace: 'trace', debug: 'debug', info: 'info', warning: 'warning', warn: 'warning', error: 'error', fatal: 'error' };
const lvRank = lv => (LV[String(lv || '').toLowerCase()] === undefined ? 2 : LV[String(lv || '').toLowerCase()]);
const LOG_LEVEL_RE = /\blevel=([a-z]+)\b/i;
const LOG_TIME_RE = /\btime="([^"]+)"/;
const LOG_MSG_RE = /\bmsg="((?:[^"\\]|\\.)*)"/;
function fmtLogTime(iso) {
  const d = new Date(iso);
  if (isNaN(d.getTime())) { const m = /T(\d{2}:\d{2}:\d{2})/.exec(iso); return m ? m[1] : ''; }
  return d.toLocaleTimeString('zh-CN', { hour12: false });
}
function normLog(l) {                       // 把 mihomo 原始行里的 time/level/msg 拆成时间、级别、正文
  let lv = LV_NAME[String(l.lv || '').toLowerCase()] || 'info';
  let m = String(l.m == null ? '' : l.m);
  let t = l.t || '';
  const hit = LOG_LEVEL_RE.exec(m);
  if (hit && LV_NAME[hit[1].toLowerCase()]) {
    lv = LV_NAME[hit[1].toLowerCase()];
    m = m.replace(LOG_LEVEL_RE, '').replace(/^\s+/, '');
  }
  const th = LOG_TIME_RE.exec(m);
  if (th) {
    if (!t) t = fmtLogTime(th[1]);
    m = m.replace(LOG_TIME_RE, '').replace(/^\s+/, '');
  }
  const mh = LOG_MSG_RE.exec(m);
  if (mh) m = mh[1].replace(/\\"/g, '"').replace(/\\n/g, ' ');
  return { t, lv, m: m.trim() };
}

async function api(path, body, method) {
  const m = method || (body !== undefined ? 'POST' : 'GET');
  const opt = { method: m, headers: reqHeaders(m !== 'GET') };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  const txt = await r.text();
  let data; try { data = txt ? JSON.parse(txt) : {}; } catch (e) { data = { error: txt.slice(0, 300) }; }
  if (!r.ok && data.error === undefined) data.error = 'HTTP ' + r.status;
  return data;
}

function toast(msg, kind) {
  const el = document.createElement('div'); el.className = 'toast ' + (kind || ''); el.textContent = msg;
  $('#toasts').appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = '.3s'; setTimeout(() => el.remove(), 350); }, 3800);
}
function pg(name) { return $('.page[data-page="' + name + '"]'); }
function applyTheme(t) {
  const v = t === 'light' || t === 'dark' ? t : '';
  if (document.documentElement.dataset.theme !== v) {
    if (v) document.documentElement.dataset.theme = v; else delete document.documentElement.dataset.theme;
  }
}
function modal(title, body, foot, small) {
  $('#modal-title').textContent = title; $('#modal-body').innerHTML = body; $('#modal-foot').innerHTML = foot || '';
  $('#modal').classList.toggle('sm', !!small); $('#modal-mask').style.display = 'flex';
}
UI.closeModal = () => { $('#modal-mask').style.display = 'none'; };
UI.showJob = j => {
  if (!j) { toast('没有进行中的任务', 'warn'); return; }
  modal(OPNAME[j.op] || j.op, '<pre class="out">' + esc(j.out || (j.done ? '（无输出）' : '进行中…')) + '</pre>' + (j.err ? '<div class="bad">' + esc(j.err) + '</div>' : ''),
    '<button class="btn primary" data-act="modal-close">关闭</button>');
};
UI.copy = async (text, el) => {
  try { await navigator.clipboard.writeText(text); toast('已复制', 'ok'); }
  catch (e) { const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); toast('已复制', 'ok'); } catch (e2) { toast('复制失败', 'bad'); } ta.remove(); }
  if (el) { const old = el.textContent; el.textContent = '✓'; setTimeout(() => { el.textContent = old; }, 1200); }
};

/* ---------------------------------------------------------------- 导航与顶栏 */
function nav(page) {
  if (!TITLES[page]) page = 'home';
  UI.page = page;
  if (location.hash !== '#' + page) history.replaceState(null, '', '#' + page);
  $$('.nav-item').forEach(a => a.classList.toggle('active', a.dataset.page === page));
  $('#page-title').textContent = TITLES[page][0]; $('#page-sub').textContent = TITLES[page][1];
  const pv = document.querySelector('.pages'); if (pv) pv.scrollTop = 0;
  if (UI.offline) { showOffline(UI.offlineMsg); return; }   // 离线时不渲染页面内容，只留兜底面板
  $$('.page').forEach(p => { p.style.display = p.dataset.page === page ? '' : 'none'; });
  renderTopbar(); render(page);
}
function renderTopbar() {
  const s = UI.status || {}; const el = $('#topbar-actions'); const busy = !!s.busy;
  let h = '';
  if (UI.page === 'proxies') h = '<button class="btn" data-act="delayall" ' + (busy || !s.running ? 'disabled' : '') + '>⟳ 测全部延迟</button><button class="btn primary" data-act="test" ' + (busy || !s.running ? 'disabled' : '') + '>⚡ 智能优选</button>';
  else if (UI.page === 'profiles') h = '<button class="btn" data-act="subupdate" ' + (busy ? 'disabled' : '') + '>⟳ 更新全部订阅</button><button class="btn primary" data-act="subadd-open" ' + (busy ? 'disabled' : '') + '>＋ 添加订阅</button>';
  else if (UI.page === 'connections') h = '<button class="btn danger" data-act="connall" ' + (!s.running ? 'disabled' : '') + '>断开全部</button>';
  else if (UI.page === 'rules') h = '<button class="btn primary" data-act="rules-edit">✎ 编辑域名列表</button><button class="btn" data-act="rules-edit" data-file="google">✎ 编辑 Google 专表</button><button class="btn" data-act="open-dir" data-what="rules">打开规则文件</button>';
  else if (UI.page === 'logs') h = '<button class="btn" data-act="logs-source">' + (UI.logSource === 'error' ? '内核日志' : '错误日志') + '</button><div class="seg" id="log-seg">' + ['info', 'warning', 'error', 'debug'].map(l => '<button data-act="logs-level" data-level="' + l + '" class="' + (UI.logLevel === l ? 'active' : '') + '">' + l + '</button>').join('') + '</div><button class="btn" data-act="logs-pause">' + (UI.logPaused ? '▶ 继续' : '⏸ 暂停') + '</button><button class="btn" data-act="logs-clear">清空</button><button class="btn" data-act="open-dir" data-what="logs">日志目录</button>';
  else if (UI.page === 'settings') h = '<button class="btn" data-act="check" ' + (busy || !s.running ? 'disabled' : '') + '>连通检查</button><button class="btn" data-act="checkfull" ' + (busy || !s.running ? 'disabled' : '') + '>完整检查</button><button class="btn primary" data-act="reload" ' + (busy ? 'disabled' : '') + '>重载配置</button>';
  else if (UI.page === 'tests') h = '<button class="btn" data-act="delayall" ' + (busy || !s.running ? 'disabled' : '') + '>⟳ 测全部延迟</button><button class="btn primary" data-act="test" ' + (busy || !s.running ? 'disabled' : '') + '>⚡ 智能优选</button>';
  else if (UI.page === 'home') h = '<button class="btn" data-act="check" ' + (busy || !s.running ? 'disabled' : '') + '>连通检查</button><button class="btn" data-act="reload" ' + (busy ? 'disabled' : '') + '>重载配置</button><span class="pill ' + (s.running ? 'on' : '') + '" id="pill-mode">' + (UI.offline ? '' : ({ rule: '规则模式', global: '全局模式', direct: '直连模式' }[s.mode] || '规则模式')) + '</span>';
  el.innerHTML = h;
}
function render(page) {
  if (page === 'home') renderHome();
  else if (page === 'proxies') renderProxies();
  else if (page === 'profiles') renderProfiles();
  else if (page === 'connections') renderConnections();
  else if (page === 'rules') renderRules();
  else if (page === 'logs') renderLogs();
  else if (page === 'tests') renderTests();
  else if (page === 'settings') renderSettings();
  manageStreams();
}

/* ---------------------------------------------------------------- 后台任务 */
async function runJob(op, body, label) {
  const r = await api('/api/' + op, body || {});
  if (r.error && !r.started) { toast((label || OPNAME[op] || op) + ' 失败：' + r.error, 'bad'); return; }
  if (!r.started) { toast('另一个操作正在进行：' + (OPNAME[r.busy] || r.busy || '…'), 'warn'); return; }
  UI.curJob = r.job; UI.lastJob = r.job; updateBanner(); renderTopbar();
}
function updateBanner() {
  const b = $('#banner');
  if (UI.curJob) { b.style.display = 'flex'; if (!$('#banner-text').textContent) $('#banner-text').textContent = '任务进行中…'; }
  else { b.style.display = 'none'; $('#banner-text').textContent = ''; }
}
async function pollJob() {
  if (!UI.curJob) return;
  const j = await api('/api/job?id=' + encodeURIComponent(UI.curJob));
  if (j.error) { UI.curJob = null; updateBanner(); return; }
  const lines = (j.out || '').replace(/\s+$/, '').split('\n').filter(Boolean);
  const tail = lines.length ? lines[lines.length - 1] : '…';
  $('#banner-text').textContent = (OPNAME[j.op] || j.op) + '：' + tail.slice(0, 140);
  if (j.done) {
    UI.curJob = null; updateBanner(); renderTopbar();
    if (j.err) toast((OPNAME[j.op] || j.op) + ' 出错：' + j.err, 'bad');
    else toast((OPNAME[j.op] || j.op) + (j.ok === false ? ' 未成功（查看输出）' : ' 完成'), j.ok === false ? 'warn' : 'ok');
    if ((j.out || '').trim() || j.err) UI.showJob(j);
    if (j.op === 'update' && j.ok) {          // 更新应用完成：自动重启控制台加载新代码
      toast('更新完成，正在重启控制台…', 'ok');
      try { await api('/api/restart-console', {}); } catch (e) { /* 控制台即将退出 */ }
      setTimeout(() => location.reload(), 5000);
      return;
    }
    await tick();
    if (['start', 'stop', 'restart', 'test', 'reload', 'subupdate', 'subadd', 'subrm', 'subtoggle', 'rules', 'delay'].includes(j.op)) {
      UI.nodes = []; UI.groups = []; render(UI.page);
    }
  }
}

/* ---------------------------------------------------------------- 离线兜底 */
function showOffline(msg) {
  UI.offline = true; UI.offlineMsg = msg || '';
  $('#core-dot').className = 'dot bad';
  $('#core-text').textContent = '控制台无响应';
  $('#core-sub').textContent = '无法连接 ' + location.host + ' · 请确认 aiproxy 正在运行';
  const ps = $('#pill-side'); if (ps) { ps.textContent = ''; ps.className = 'pill'; }
  renderTopbar();                                          // 顶栏照常渲染，再统一置灰，避免离线时顶栏空白
  $$('#topbar-actions .btn').forEach(b => { b.disabled = true; });
  const box = $('#net-err');
  if (box) {
    box.style.display = '';
    box.innerHTML = `<div class="boot-error">
      <h3>⚠ 控制台无响应</h3>
      <p>页面连不上本地控制台 <span class="mono">${esc(location.origin)}</span>。常见原因：aiproxy 已退出、控制台进程正在重启、端口被其它程序占用，或浏览器插件拦截了本机请求。</p>
      <pre>${esc(msg || '请求失败（无响应）')}</pre>
      <div class="be-actions">
        <button class="btn primary" data-act="net-retry">重试连接</button>
        <button class="btn" data-act="open-dir" data-what="logs">打开日志目录</button>
        <span class="mut" style="font-size:11.5px">控制台地址 <span class="mono">${esc(location.origin)}</span></span>
      </div></div>`;
  }
  $$('.page').forEach(p => { p.style.display = 'none'; });
}
function clearOffline() {
  if (!UI.offline) return;
  UI.offline = false;
  const box = $('#net-err'); if (box) { box.style.display = 'none'; box.innerHTML = ''; }
  nav(UI.page || 'home');          // 恢复后重建当前页，顶栏按钮由 renderTopbar 解锁
}

/* ---------------------------------------------------------------- 轮询：状态 / 连接 */
async function tick() {
  try {
    const s = await api('/api/status');
    if (!s || s.error || typeof s.running !== 'boolean') { showOffline('status 响应不完整：' + String(JSON.stringify(s)).slice(0, 200)); return; }
    UI.status = s; updateChrome(); clearOffline();
    if (UI.page === 'home') { if (!UI_targets) await loadTargets(); renderHome(true); if (!UI.env && !UI._envLoading) loadEnv(); }
    paintHomeLive();   // 侧栏流量/内存/连接在任意页面都刷新
    if (UI.page === 'tests') { if (!UI_targets) await loadTargets(); renderTests(true); }
    if (UI.page === 'proxies' && s.running && !UI.curJob && Date.now() - (UI._lastNodes || 0) > 6000) { UI._lastNodes = Date.now(); await loadNodes(); if (UI.page === 'proxies') renderProxies(true); }
    if (UI.page === 'settings') renderSettings(true);   // sig 没变会直接返回；开关/状态变了能立即反映
    if (UI.page === 'profiles' && Date.now() - (UI._lastProf || 0) > 15000) { UI._lastProf = Date.now(); renderProfiles(true); }
  } catch (e) { showOffline(e && e.message ? e.message : String(e)); }
  if (UI.curJob) pollJob();
}
function updateChrome() {
  const s = UI.status; if (!s) return;
  $('#core-dot').className = 'dot ' + (s.running ? (s.busy ? 'busy' : 'on') : '');
  $('#core-text').textContent = s.running ? ('内核 运行中' + (s.busy ? ' · ' + (OPNAME[s.busy] || s.busy) : '')) : '内核 未运行';
  $('#core-sub').innerHTML = s.running
    ? '<span class="cs-line">127.0.0.1:' + esc(s.port) + '</span><span class="cs-line">' + esc(s.nodes_alive + '/' + s.nodes_total) + ' 存活 · 规则 ' + esc(s.rules_count || 0) + ' 条</span>'
    : 'aiproxy · mihomo ' + esc(s.core_version || '');
  $('#nav-alive').textContent = s.running ? (s.nodes_alive + '/' + s.nodes_total) : '';
  $('#nav-rules').textContent = s.rules_count || '';
  applyTheme(s.theme);
  const modeText = ({ rule: '规则模式', global: '全局模式', direct: '直连模式' }[s.mode] || '规则模式');
  const side = $('#pill-side'); if (side) { side.textContent = s.running ? modeText.replace('模式', '') : ''; side.className = 'pill ' + (s.running ? 'on' : ''); }
  const pm = $('#pill-mode'); if (pm) { pm.textContent = modeText; pm.className = 'pill ' + (s.running ? 'on' : ''); }
}
async function loadNodes() {
  if (!UI.status || !UI.status.running) { UI.nodes = []; UI.groups = []; return; }
  const [n, g] = await Promise.all([api('/api/nodes'), api('/api/groups')]);
  UI.nodes = n.nodes || []; UI.groups = g.groups || []; UI.mode = g.mode || UI.status.mode;
}

/* ---------------------------------------------------------------- 首页 */
let UI_targets = null;   // {ai:[{name,url,core}], global:[...]}，/api/targets 加载一次，改完刷新
let UI_tgGroup = 'ai';   // 当前添加目标弹窗所属组
let UI_subEdit = '';     // 编辑订阅时的原名称（改名校验/替换用；空=新增）
async function loadTargets() {
  const r = await api('/api/targets');
  if (r.ai && r.global) UI_targets = r;
  return UI_targets;
}
function verifyChipHtml(t, r, group, prio) {
  // 2xx/3xx 绿色通过；4xx 琥珀色（有回包但被拒/被拦，如 Claude 地区限制 403）；0/5xx 红色不可达
  const cls = !r || !r[0] ? 'bad' : (r[0] < 400 ? 'ok' : (r[0] < 500 ? 'warn' : 'bad'));
  const latency = r ? Math.round(r[1]) + ' ms' : '—';
  return '<div class="vchip' + (prio ? ' prio' : '') + '">' +
    '<div class="vh"><span class="vn" title="' + esc(t.url) + '">' + esc(t.name) + '</span>' +
    '<span class="v ' + cls + '"><span>' + (r ? r[0] : '×') + '</span><span class="mut">' + latency + '</span></span>' +
    '<button class="vchip-x" data-act="tg-del" data-group="' + group + '" data-name="' + esc(t.name) + '" title="删除该目标">×</button></div>' +
    '<div class="vf"><button class="vchip-btn" data-act="tg-retest" data-group="' + group + '" data-name="' + esc(t.name) + '" title="只测这一个">重测</button>' +
    '<button class="vchip-btn' + (t.core ? ' core' : '') + '" data-act="tg-core" data-group="' + group + '" data-name="' + esc(t.name) + '" title="切换是否参与优选判定">' + (t.core ? '判定' : '不判定') + '</button></div>' +
  '</div>';
}
function verifyChips(sv, targets, group, skipName) {
  const tv = (targets || (group === 'global' ? UI_targets && UI_targets.global : UI_targets && UI_targets.ai) || []);
  const rows = tv.filter(t => t.name !== skipName).map(t => verifyChipHtml(t, (sv || {})[t.name], group)).join('');
  if (rows) return rows;
  return tv.length ? '' : '<div class="mut" style="font-size:12px">尚未配置目标。</div>';   // 只剩优先项时不再提示「尚未配置」
}
/* ---------------------------------------------------------------- 首页仪表盘 / 测试页（对齐 Clash 仪表盘） */
// 首页只读紧凑视图：每个目标一个小条（名称 + 状态码 + 延迟），重测/判定/删除仍去「测试」页
function verifyChipsHome(sv, targets) {
  const tv = targets || [];
  if (!tv.length) return '<div class="mut" style="font-size:12px">尚未配置目标。</div>';
  return tv.map(t => {
    const r = (sv || {})[t.name];
    const cls = !r || !r[0] ? 'bad' : (r[0] < 400 ? 'ok' : (r[0] < 500 ? 'warn' : 'bad'));
    return '<div class="hchip" title="' + esc(t.name + ' · ' + (r ? r[0] + ' · ' + Math.round(r[1]) + ' ms' : '未测') + ' · ' + t.url) + '">' +
      '<span class="hn">' + esc(t.name === 'Google 搜索' ? 'Google' : t.name.replace(/\s*网页$/, '')) + '</span>' +
      '<span class="hv ' + cls + '"><b>' + (r ? r[0] : '×') + '</b><i>' + (r ? Math.round(r[1]) : '—') + '</i></span></div>';
  }).join('');
}
function webTestHtml(s) {
  const row = (label, sv, tv) => {
    tv = tv || [];
    const any = sv && Object.keys(sv).length > 0;
    const okN = tv.filter(t => { const r = (sv || {})[t.name]; return r && (t.core ? r[0] > 0 : (r[0] >= 200 && r[0] < 400)); }).length;
    const cls = !any ? '' : (tv.length && okN === tv.length ? 'on' : (okN ? 'warn' : 'bad'));
    return '<div class="wtest"><div class="wtest-h"><b>' + label + '</b><span class="pill ' + cls + '">' + (any ? okN + '/' + tv.length + ' 可达' : '未验证') + '</span></div>' +
      '<div class="hchips">' + verifyChipsHome(sv, tv) + '</div></div>';
  };
  return row('AI 可用性', s.last_verify, UI_targets && UI_targets.ai) + row('外网通用站', s.global_verify, UI_targets && UI_targets.global);
}
let _geoRegionNames;
function geoRegionZh(cc) {
  // 国家/地区名本地化成中文（浏览器内置 CLDR，不联网、不加依赖）；不支持时回退英文原名
  try {
    if (_geoRegionNames === undefined) _geoRegionNames = (typeof Intl !== 'undefined' && Intl.DisplayNames) ? new Intl.DisplayNames(['zh-CN'], { type: 'region' }) : null;
    const n = _geoRegionNames ? _geoRegionNames.of(cc) : '';
    return n && n !== cc ? n : '';
  } catch (e) { return ''; }
}
const GROUP_ZH = { AI: 'AI 组', PROXY: '外网组', MUSE: 'Muse 组', AUTO: '自动优选', FALLBACK: '故障切换', 'PROXY-AUTO': '外网自动', 'PROXY-FALLBACK': '外网备用', DIRECT: '直连' };
function groupLabelZh(n) {
  if (GROUP_ZH[n]) return GROUP_ZH[n];
  const m = /^AI-([A-Z]{2})$/.exec(n || '');
  if (m) { const r = geoRegionZh(m[1]); if (r) return r + '节点池'; }
  return n;
}
function geoNetLabel(g) {
  // 仅当数据源给了机房/代理/移动标记时才下结论；标记缺失不猜
  const tags = [];
  if (g.hosting === 'true') tags.push('机房/托管 IP');
  if (g.proxy === 'true') tags.push('代理/VPN 出口');
  if (g.mobile === 'true') tags.push('移动网络');
  if (!tags.length && (g.hosting !== '' || g.mobile !== '')) tags.push('普通宽带（未见机房/代理标记）');
  return tags.join(' · ');
}
function geoTilesHtml(g, tiles) {
  const cc = String(g.countryCode || '').toUpperCase();
  const cname = geoRegionZh(cc) || g.country || '';
  const rows = [
    ['出口 IP', g.query || '—'],
    ['国家 / 地区', [cname, cc ? '(' + cc + ')' : '', g.regionName].filter(Boolean).join(' ') || '—'],
    ['城市', [g.city, g.district && g.district !== g.city ? g.district : '', g.postal].filter(Boolean).join(' · ') || '—'],
    ['时区', [g.timezone, g.utcOffset].filter(Boolean).join(' · ') || '—'],
    ['运营商', g.isp || g.org || '—'],
    ['AS', g.asFull || g.as || '—'],
  ];
  const ipType = [g.ipVersion, g.colo ? 'Cloudflare 机房 ' + g.colo : '', geoNetLabel(g)].filter(Boolean).join(' · ');
  if (ipType) rows.push(['IP 类型', ipType]);
  const orgLine = [g.org && g.org !== g.isp ? g.org : '', g.domain && g.domain !== g.org ? g.domain : ''].filter(Boolean).join(' · ');
  if (orgLine) rows.push(['所属组织', orgLine]);
  const rev = g.reverse || g.domain || '';
  if (rev) rows.push(['反向解析', rev]);
  if (g.source) rows.push(['数据来源', g.source + (g.sourceMs ? ' · ' + g.sourceMs + ' ms' : '')]);
  // 首页对齐 Clash：只平铺 6 项核心信息（出口 IP / 地区 / 城市 / 时区 / 运营商 / AS），
  // IP 类型、所属组织、反向解析、数据来源收进悬浮提示，不占纵向空间。
  const extra = rows.slice(6);
  const tip = extra.length ? ' title="' + esc(extra.map(r => r[0] + '：' + r[1]).join('\n')) + '"' : '';
  return '<div class="' + (tiles ? 'geo-tiles' : 'geo-kv') + '"' + tip + '>' + rows.slice(0, 6).map(r => {
    const isIp = r[0] === '出口 IP' && g.query;
    const copy = isIp ? ' data-act="copy" data-copy="' + esc(g.query) + '" style="cursor:pointer"' : '';
    const val = tiles ? ' title="' + esc(r[1] + (isIp ? ' · 点击复制' : '')) + '"' : '';
    const cell = '<span class="mono"' + copy + val + '>' + esc(r[1]) + '</span>';
    return tiles ? '<div class="geo-item"><b>' + r[0] + '</b>' + cell + '</div>' : '<b>' + r[0] + '</b>' + cell;
  }).join('') + '</div>';
}
function geoCardHtml(s, tiles) {
  // 两组出口分开显示：AI 网站走 AI 组，普通外网走外网组，两边出口 IP 可以不是一个
  const g = s.geo_info || {};
  const a = s.ai_geo_info || {};
  const hasG = !!(g.query || s.exit_geo), hasA = !!(a.query || s.ai_exit_geo);
  if (!hasG && !hasA) return '<div class="mut" style="font-size:12px">尚无出口信息：点「刷新」或等下一次节点验证后自动填充。</div>';
  let h = '';
  h += '<div class="geo-sec geo-sec-ai"><div class="geo-sec-h"><span class="geo-tag ai">AI 组出口</span><span class="mut">AI 网站实际看到的</span>' +
    // 2026-12-23：出口地区硬锁（config.ai_region_lock）。锁着但实际出口不是该国时标红，别让「看起来正常」掩盖跑偏。
    (s.ai_lock ? '<span class="geo-tag" style="margin-left:auto;' + (s.ai_lock_ok ? '' : 'color:#e5484d;border-color:#e5484d') + '">' +
      (s.ai_lock_ok ? '已锁 ' : '⚠ 应锁 ') + esc(s.ai_lock_label || s.ai_lock) + (s.ai_lock_ok ? '' : '，实际不在该国') + '</span>' : '') +
    '</div>';
  if (a.query) h += geoTilesHtml(a, tiles);
  else h += '<div class="mut" style="font-size:12px">' + esc(s.ai_exit_geo || '尚未探测到 AI 组出口（点「刷新」重试）。') + '</div>';
  h += '</div>';
  h += '<div class="geo-sec geo-sec-wan"><div class="geo-sec-h"><span class="geo-tag">外网组出口</span><span class="mut">普通外网（非 AI 站点）</span></div>';
  if (g.query) h += geoTilesHtml(g, tiles);
  else h += '<div class="mut" style="font-size:12px">' + esc(s.exit_geo || '尚无出口信息。') + '</div>';
  h += '</div>';
  return h;
}

function paintHomeLive() {
  const s = UI.status || {};
  const t = s.traffic_stats || {};
  const set = (id, v) => { const el = $('#' + id); if (el) el.textContent = v; };
  set('hs-down', fmtB(t.down_total || 0));
  set('hs-up', fmtB(t.up_total || 0));
  set('hs-conns', String(t.conns || 0));
  set('hs-mem', fmtB(t.mem || 0));
  if (UI.page !== 'home') return;   // 以下只更新首页
  set('hs-uptime', fmtDur(s.uptime));
  const gt = $('#hs-geo-time'); if (gt) { const tA = s.ai_geo_time || 0, tG = s.geo_time || 0; gt.textContent = tA ? 'AI 出口更新于 ' + fmtAgo(tA) : (tG ? '更新于 ' + fmtAgo(tG) : ''); }
  const box = $('#hs-geo'); if (box) { const sig = JSON.stringify(s.geo_info || {}) + '|' + (s.exit_geo || '') + '|' + JSON.stringify(s.ai_geo_info || {}) + '|' + (s.ai_exit_geo || '') + '|' + (s.ai_lock || '') + '|' + (s.ai_lock_ok ? 1 : 0); if (box.dataset.sig !== sig) { box.dataset.sig = sig; box.innerHTML = geoCardHtml(s, true); } }
}
function prioRowHtml(s) {
  const aiTargets = (UI_targets && UI_targets.ai) || [];
  const prio = aiTargets[0] || null;
  return prio ? '<div class="prio-row"><span class="prio-tag" title="验证目标列表第一条：优先验证、优先判定">优先</span>' +
    verifyChipHtml(prio, (s.last_verify || {})[prio.name], 'ai', true) + '</div>' : '';
}
function pickProgressHtml(s) {
  const p = (s && s.pick_progress) || {};
  if (!s || !(s.testing || s.busy === 'test') || !p.stage) return '';
  const pct = Math.max(0, Math.min(100, Number(p.percent) || 0));
  return '<div class="pick-prog" style="margin-top:8px">' +
    '<div class="mut" style="font-size:12px">智能优选进度：<b>' + pct + '%</b> · ' + (p.group ? esc(p.group) + ' · ' : '') + esc(p.stage) + '</div>' +
    '<div style="height:6px;background:rgba(127,127,127,.25);border-radius:3px;overflow:hidden;margin-top:4px">' +
    '<div style="height:100%;width:' + pct + '%;background:#4c8dff;transition:width .3s"></div></div></div>';
}
function renderTests(light) {
  const s = UI.status; const el = pg('tests'); if (!s) { el.innerHTML = '<div class="empty">加载中…</div>'; return; }
  const sig = [s.running, s.busy, s.pinned, s.selected, s.nodes_alive, s.nodes_total, s.last_test,
    JSON.stringify(s.pick_progress || {}),
    JSON.stringify(s.last_verify || {}), JSON.stringify(s.global_verify || {}), JSON.stringify(s.bad || {}), JSON.stringify(s.bad_global || {}),
    s.claude_region || '', s.global_pinned || '', s.watch_global_ok || 0, JSON.stringify(s.geo_info || {}), s.exit_geo || '', JSON.stringify(s.ai_geo_info || {}), s.ai_exit_geo || '',
    UI_targets ? JSON.stringify(UI_targets) : ''].join('|');
  if (light && sig === UI.testsSig) return;
  UI.testsSig = sig;
  const running = s.running, busy = !!s.busy;
  const aiTargets = (UI_targets && UI_targets.ai) || [];
  const prioRow = prioRowHtml(s);
  el.innerHTML = `
  <div class="grid g-2">
    <div class="card"><h2>AI 可用性验证 <span class="right"><span class="mut">${s.last_verify && Object.keys(s.last_verify).length ? '上次 ' + fmtAgo(s.last_test || 0) : ''}</span><button class="btn sm" data-act="verify" ${running ? '' : 'disabled'}>立即验证</button><button class="btn sm" data-act="tg-add" data-group="ai" title="添加验证目标">＋目标</button></span></h2>
      ${prioRow}
      <div class="geo-line">${s.claude_region ? '<span class="pill ' + (s.claude_region === 'ok' ? 'on' : 'warn') + '" title="claude.ai 登录页探测结果">Claude ' + ({ ok: '可用', region: '地区被拒', challenge: '被 Cloudflare 拦截' }[s.claude_region] || esc(s.claude_region)) + '</span>' : ''}<span class="mut" title="节点优选 / 看门狗：Claude 出口地区被拒(region)才拉黑换节点；被 Cloudflare 挑战(challenge)只展示、不否决节点">地区判定已纳入节点优选</span></div>
      <div class="verify-grid">${verifyChips(s.last_verify, aiTargets, 'ai', prioRow ? aiTargets[0].name : null)}</div>
      ${Object.keys(s.bad || {}).length ? '<div class="mut" style="margin-top:6px;font-size:12px">黑名单 ' + Object.keys(s.bad).length + ' 个节点 <a href="#" data-act="clearbad">清除</a></div>' : ''}
    </div>
    <div class="card global-card"><h2>外网通用站验证 <span class="right">${s.global_pinned ? '<span class="pill mute" title="' + esc(s.global_pinned) + '">' + esc(s.global_pinned) + '</span>' : ''}<span class="mut">${s.global_verify && Object.keys(s.global_verify).length ? '上次 ' + fmtAgo(s.watch_global_ok || 0) : ''}</span><button class="btn sm" data-act="verify-global" ${running ? '' : 'disabled'}>立即验证</button><button class="btn sm" data-act="tg-add" data-group="global" title="添加验证目标">＋目标</button></span></h2>
      <div class="verify-grid">${verifyChips(s.global_verify, UI_targets && UI_targets.global, 'global')}</div>
      ${Object.keys(s.bad_global || {}).length ? '<div class="mut" style="margin-top:6px;font-size:12px">外网黑名单 ' + Object.keys(s.bad_global).length + ' 个节点</div>' : ''}
    </div>
  </div>
  <div class="grid g-2" style="margin-top:6px">
    <div class="card"><h2>节点延迟测试 <span class="right"><span class="mut">${s.nodes_alive}/${s.nodes_total} 存活</span></span></h2>
      <div class="mut" style="font-size:12px">测全部延迟只刷新每个节点的延迟；智能优选会按延迟排序 → 真实端点验证 → 固定最快的可用节点。当前：${esc(s.pinned || s.selected || '未选择')}${s.pinned ? '（已固定）' : '（自动）'}</div>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap"><button class="btn" data-act="delayall" ${busy || !running ? 'disabled' : ''}>⟳ 测全部延迟</button><button class="btn primary" data-act="test" ${busy || !running ? 'disabled' : ''}>⚡ 智能优选</button></div>
      ${pickProgressHtml(s)}
    </div>
    <div class="card"><h2>出口地区（按 IP 粗判）</h2>
      <div id="tests-geo">${geoCardHtml(s, true)}</div>
      <div class="mut" style="margin-top:8px;font-size:12px">AI 组出口经 chatgpt.com/cdn-cgi/trace 取 IP、外网组出口经 ip-api.com 等接口查询；仅供控制台展示，不参与节点判定。</div>
    </div>
  </div>`;
}
function dnsCheckHtml() {
  const r = UI.dnsCheck;
  if (!r) return '<span class="mut">未检测 · 点右上「检测解析」：AI 登录域名应返回 198.18.x.x 假 IP，其余返回真实 IP。</span>';
  const items = r.items || [];
  if (!items.length) return '<span class="mut">未取得结果（内核未运行或 DNS 未监听）</span>';
  return items.map(x => {
    const cls = !x.ok ? 'bad' : (x.tag === 'AI' ? (x.fake ? 'ok' : 'warn') : 'plain');
    const label = !x.ok ? '无应答' : (x.fake ? '假 IP ✓' : (x.tag === 'AI' ? '真实 IP（未命中白名单）' : '真实 IP'));
    return '<div class="dns-chip ' + cls + '"><b>' + esc(x.name) + '</b><code>' + esc((x.ips || []).join(', ') || '—') + '</code><span>' + label + '</span></div>';
  }).join('');
}
function renderHome(light) {
  const s = UI.status; const el = pg('home'); if (!s) { el.innerHTML = '<div class="empty">加载中…</div>'; return; }
  const sig = [s.running, s.pinned, s.selected, s.mode, s.busy, JSON.stringify(s.pick_progress || {}), s.sysproxy && s.sysproxy.enabled, s.autostart, s.nodes_alive, s.nodes_total,
    JSON.stringify(s.tun || {}), JSON.stringify(s.dns || {}), JSON.stringify(s.last_verify), JSON.stringify(s.global_verify || {}), s.watchdog_ok, s.watch_interval, JSON.stringify(s.breaker || {}), s.uptime >= 60 ? Math.floor(s.uptime / 60) : 0,
    s.port, s.rules_count, s.core_version, s.claude_region || '', s.exit_geo || '', JSON.stringify(s.sys_info || {}),
    JSON.stringify(s.alerts || []), JSON.stringify(s.stats_today || {}), s.global_pinned || '', s.global_selected || '',
    JSON.stringify(s.ai_geo_info || {}), JSON.stringify(s.geo_info || {}), s.ai_exit_geo || '',
    UI_targets && UI_targets.ai ? UI_targets.ai.map(t => t.name + (t.core ? '+' : '-')).join(',') : '',
    UI_targets && UI_targets.global ? UI_targets.global.map(t => t.name + (t.core ? '+' : '-')).join(',') : '', UI.dnsCheckStamp || 0].join('|');
  if (light && sig === UI.homeSig) { const u = $('#home-uptime'); if (u) u.textContent = fmtDur(s.uptime); return; }
  UI.homeSig = sig;
  const running = s.running, mode = s.mode || 'rule', sp = s.sysproxy || {};
  const nodeLine = s.pinned ? '已固定' : (s.selected ? 'AI 组当前 ' + groupLabelZh(s.selected) + '（自动）' : '—');
  const alerts = s.alerts || [], st = s.stats_today || {};
  const src = st.alive_by_source || {}, reg = st.alive_by_region || {};
  const hasStats = st.alive_total != null || st.ai_core_pass != null || st.global_sens_pass != null;
  const gtv = (UI_targets && UI_targets.global) || [];
  const sensTv = gtv.filter(t => !t.core);
  const sensOk = sensTv.filter(t => { const r = (s.global_verify || {})[t.name]; return r && r[0] >= 200 && r[0] < 400; }).length;
  const extName = s.global_pinned || s.global_selected || '—';
  const extGeo = s.exit_geo || '';
  const regTop = Object.entries(reg).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([k, v]) => esc(k) + ' ' + v).join(' · ');
  const srcLine = Object.entries(src).map(([k, v]) => esc(k) + ' ' + v).join(' · ');
  const dnsOn = !!(s.dns && s.dns.fake_ip);
  el.innerHTML = `
  <div class="home-dash">
  <div class="card hero-bar chart-card hd-hero">
    <div class="hero-top">
      <div class="herobar-node">
        <span class="dot ${running ? 'on' : ''}"></span>
        <div class="node" title="${esc(s.pinned || s.selected || '')}">${running ? esc(s.pinned || s.selected || '自动选择中…') : '未运行'}</div>
        ${s.ai_lock ? '<span class="geo-tag" style="' + (s.ai_lock_ok ? '' : 'color:var(--bad);border-color:var(--bad)') + '">' + (s.ai_lock_ok ? '已锁 ' : '⚠ 应锁 ') + esc(s.ai_lock_label || s.ai_lock) + '</span>' : ''}
      </div>
      <div class="herobar-actions">
        <div class="seg mini hero-mode" title="代理模式：规则=国内直连 + AI 域名走 AI 组 + 常用外网站走外网组，其余直连；全局=全部流量走 AI 组；直连=全部不走代理">${['rule', 'global', 'direct'].map(m => '<button data-act="mode" data-mode="' + m + '" class="' + (mode === m ? 'active' : '') + '">' + ({ rule: '规则', global: '全局', direct: '直连' }[m]) + '</button>').join('')}</div>
        <button class="btn primary sm" data-act="start" ${running || s.busy ? 'style="display:none"' : ''}>▶ 启动</button>
        <button class="btn danger sm" data-act="stop" ${running && !s.busy ? '' : 'style="display:none"'}>■ 停止</button>
        <button class="btn sm" data-act="restart" ${s.busy ? 'disabled' : ''}>↻ 重启</button>
      </div>
    </div>
    <div class="hero-sub">${running ? esc(nodeLine) + ' · 存活 ' + s.nodes_alive + '/' + s.nodes_total : '点击「启动」：拉取订阅 → 测活 → AI 可用性优选 → 固定最佳节点'}</div>
    <div class="kpi-row">
      <div class="kpi"><b id="rate-down">0 B/s</b><span>下载 ↓</span></div>
      <div class="kpi"><b id="rate-up">0 B/s</b><span>上传 ↑</span></div>
      <div class="kpi"><b id="home-uptime">${fmtDur(s.uptime)}</b><span>运行时长</span></div>
      <div class="kpi"><b title="${esc(s.core_version || '')}">${esc(s.core_version || '—')}</b><span>内核</span></div>
    </div>
    ${pickProgressHtml(s)}
    <div class="chart-head"><span id="chart-peak">峰值 —</span><span class="mut chart-legend">最近 2 分钟 · <i class="lg down"></i>下载 <i class="lg up"></i>上传</span></div>
    <div class="chart-box"><canvas class="chart" id="chart"></canvas></div>
  </div>

  <div class="card hd-ext">
    <h2>外网组 <span class="right">${sensTv.length ? '<span class="pill ' + (sensOk === sensTv.length ? 'on' : (sensOk ? 'warn' : 'bad')) + '" title="IP 敏感站（Reddit / X / Netflix / Spotify）通过数">敏感站 ' + sensOk + '/' + sensTv.length + '</span>' : ''}<button class="btn sm" data-act="nav" data-page="proxies">节点</button></span></h2>
    <div class="ext-node" title="${esc(extName)}"><span class="dot ${running ? 'on' : ''}"></span><b>${esc(extName)}</b></div>
    <div class="ext-geo mut" title="${esc(extGeo)}">${esc(extGeo || '尚未探测到外网组出口')}</div>
    <div class="stats-block">
      <div class="stats-h"><b>今日统计</b><span class="mut">${st.updated ? '更新于 ' + fmtAgo(st.updated) : ''}</span></div>
      ${alerts.length ? '<div class="alert-line">' + alerts.map(a => '⚠ ' + esc(a)).join('<br>') + '</div>' : ''}
      ${hasStats ? '<div class="stats-grid">' +
        '<span>存活</span><b>' + (st.alive_total != null ? st.alive_total + ' / ' + (st.nodes_total || '—') : '—') + '</b>' +
        '<span>按地区</span><b title="' + esc(regTop) + '">' + (regTop || '—') + '</b>' +
        '<span>按来源</span><b title="' + esc(srcLine) + '">' + (srcLine || '—') + '</b>' +
        '<span>AI 通过</span><b>' + (st.ai_core_pass != null ? st.ai_core_pass + ' 个（验证 ' + (st.ai_verified || 0) + '）' : '—') + '</b>' +
        '<span>外网敏感站</span><b>' + (st.global_sens_pass != null ? st.global_sens_pass + ' / ' + (st.global_sens_total || 0) + ' 通过' : '—') + '</b>' +
        '</div>' : ''}
    </div>
  </div>

  <div class="card hd-tests"><h2>网站测试 <span class="right"><button class="btn sm" data-act="nav" data-page="tests">查看详情</button></span></h2>
    ${webTestHtml(s)}
  </div>

  <div class="card hd-ip"><h2>IP 信息 <span class="right"><span class="mut" id="hs-geo-time">${(s.ai_geo_time || s.geo_time) ? (s.ai_geo_time ? 'AI 出口更新于 ' : '更新于 ') + fmtAgo(s.ai_geo_time || s.geo_time) : ''}</span>${s.claude_region ? '<span class="pill ' + (s.claude_region === 'ok' ? 'on' : 'warn') + '" title="claude.ai 登录页探测结果">Claude ' + ({ ok: '可用', region: '地区被拒', challenge: '被 Cloudflare 拦截' }[s.claude_region] || esc(s.claude_region)) + '</span>' : ''}<button class="btn sm" data-act="geo-refresh" title="只刷新出口 IP 归属，不跑节点验证、不换节点" ${running ? '' : 'disabled'}>刷新</button></span></h2>
    <div id="hs-geo">${geoCardHtml(s, true)}</div>
  </div>

  <div class="card hd-quick"><h2>快速开关 <span class="right"><span class="pill ${running ? 'on' : ''}">${running ? '内核运行中' : '内核未运行'}</span></span></h2>
    <div class="qt-grid">
    <div class="toggle-row"><div class="t"><b>系统代理</b><span>${sp.enabled ? (sp.mine ? '已由 aiproxy 接管 → 127.0.0.1:' + s.port + '（国内仍按规则直连）' : '被其它软件占用：' + esc(sp.owner || sp.server || '') + '，未改动') : '关闭 · 浏览器 / 系统不走代理'}</span></div><button class="switch ${sp.enabled && sp.mine ? 'on' : ''}" data-act="sysproxy" data-on="${sp.enabled && sp.mine ? '0' : '1'}" title="开/关系统代理"></button></div>
    <div class="toggle-row"><div class="t"><b>TUN 模式</b><span>${s.tun && s.tun.active ? '网络层接管，全部应用免配置走代理' : (s.tun && s.tun.enabled ? '已开启，等待管理员内核加载' : '关闭。开启后浏览器 / Electron / Python 全自动走代理')}</span></div><button class="switch ${s.tun && s.tun.enabled ? 'on' : ''}" data-act="tun-toggle" data-on="${s.tun && s.tun.enabled ? '0' : '1'}" title="开/关 TUN 模式"></button>${s.tun && s.tun.enabled && !s.tun.active && !s.admin ? '<button class="btn sm" data-act="tun-elevate" title="弹出 UAC，以管理员身份重启控制台与内核">管理员重启</button>' : ''}</div>
    <div class="toggle-row"><div class="t"><b>开机自启</b><span>登录后静默启动内核与看门狗（不弹窗）</span></div><button class="switch ${s.autostart ? 'on' : ''}" data-act="autostart" data-on="${s.autostart ? '0' : '1'}"></button></div>
    <div class="toggle-row"><div class="t"><b>看门狗</b><span>每 ${fmtEvery(s.watch_interval)}验证节点，首次失败 ${s.watch_recheck || 20} 秒后复查，连续 2 次失败自动换</span></div><span class="pill ${s.watchdog_ok ? 'on' : 'warn'}">${s.watchdog_ok ? fmtAgo(s.watchdog_ok) + '通过' : (running ? '等待首轮' : '未运行')}</span></div>
    <div class="toggle-row"><div class="t"><b>熔断</b><span>内核日志里拨号连续失败时十几秒内切换节点，不等看门狗</span></div><button class="switch ${(s.breaker || {}).enabled ? 'on' : ''}" data-act="breaker" data-on="${(s.breaker || {}).enabled ? '0' : '1'}" title="开/关 熔断快速切换"></button><span class="pill ${(s.breaker || {}).trips ? 'on' : ''}" title="本次运行期间熔断切换次数">${(s.breaker || {}).trips ? '已切换 ' + s.breaker.trips + ' 次' : '未触发'}</span></div>
    <div class="toggle-row wide"><div class="t"><b>内核</b><span>${running ? '运行中 · 点击关闭内核' : '已停止 · 点击启动内核'}</span></div><button class="switch ${running ? 'on' : ''}" data-act="core" data-on="${running ? '0' : '1'}"></button></div>
    </div>
    <div class="dns-compact">
      <div class="dns-item">
        <b>DNS fake-ip</b>
        <span class="mut" title="${dnsOn ? 'Muse · ChatGPT · Claude · Gemini 登录域名用 198.18.x.x 假 IP，其余域名真实解析' : '已关闭：全部域名真实解析，登录/注册时可能暴露 DNS'}">${dnsOn ? '仅 AI 登录域名走假 IP' : '已关：全部真实解析'}</span>
        <button class="switch ${dnsOn ? 'on' : ''}" data-act="dns-fakeip" data-on="${dnsOn ? '0' : '1'}" title="开/关 fake-ip（仅 AI 登录/注册域名，改完需重启内核生效）&#10;白名单：${esc(((s.dns && s.dns.fake_ip_domains) || []).join('  '))}"></button>
        <button class="btn sm" data-act="dns-check" ${running ? '' : 'disabled'} title="向内核 DNS 监听口发真实查询：AI 登录域名应回 198.18.x.x 假 IP，其余回真实 IP">检测解析</button>
      </div>
      <div class="dns-item">
        <b>上游 DNS</b>
        <input class="input" id="home-dns" placeholder="留空用默认（阿里 / 腾讯 DoH）" value="${esc(((s.dns && s.dns.nameserver) || []).join(', '))}">
        <button class="btn sm primary" data-act="dns-save" title="保存 DNS（重启内核生效）">保存</button>
      </div>
      <div class="dns-res" id="home-dns-res">${dnsCheckHtml()}</div>
    </div>
  </div>

  <div class="card hd-access"><h2>接入方式 <span class="right"><span class="mut">内核 ${esc(s.core_version || '—')} · ${esc(s.app_label || s.app_version || '—')} · Python ${esc((s.sys_info && s.sys_info.py) || '—')} · ${esc((s.sys_info && s.sys_info.os) || '—')}</span><button class="btn sm" data-act="nav" data-page="settings">更多</button></span></h2>
    <div id="home-env" class="kv">${envSkeletonHtml()}</div>
  </div>
  </div>`;
  loadEnv();
  drawChart();
}

/* 接入方式：骨架屏 → 成功内容 / 失败原因 + 重试；请求 8 秒超时，失败后 30 秒内不自动重试风暴 */
function envSkeletonHtml() {
  return '<div class="skel" aria-label="加载中"><i></i><i></i><i></i></div>';
}
function renderEnvBox(box) {
  if (!box) return;
  const e = UI.env;
  if (e && e.proxy) {
    const envStr = "$env:HTTP_PROXY='" + e.proxy + "'; $env:HTTPS_PROXY=$env:HTTP_PROXY";
    const envHtml = envStr.split('; ').map(esc).join(';<br>');
    box.innerHTML = `<b>HTTP(S)_PROXY</b><div><code class="copy" data-copy="${esc(envStr)}" title="点击复制">${envHtml}</code></div>
      <b>SOCKS5</b><div><code class="copy" data-copy="${esc(e.socks)}" title="点击复制">${esc(e.socks)}</code></div>
      <b>PAC</b><div><code class="copy" data-copy="${esc(e.pac)}" title="点击复制">${esc(e.pac)}</code></div>`;
    return;
  }
  if (UI._envErr) {
    box.innerHTML = '<div class="env-err"><span class="bad">读取接入方式失败：' + esc(UI._envErr) + '</span><button class="btn sm" data-act="env-retry">重试</button></div>';
    return;
  }
  box.innerHTML = envSkeletonHtml();
}
async function loadEnv(force) {
  if (UI.env) { renderEnvBox($('#home-env')); return; }
  if (UI._envLoading) return;
  if (!force && UI._envErr && Date.now() - (UI._envFailAt || 0) < 30000) { renderEnvBox($('#home-env')); return; }
  UI._envLoading = true; UI._envErr = '';
  renderEnvBox($('#home-env'));
  let data = null, err = '';
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 8000);
    const r = await fetch('/api/env', { signal: ctl.signal, headers: reqHeaders(false) });
    clearTimeout(timer);
    if (!r.ok) throw new Error('HTTP ' + r.status);
    data = await r.json();
  } catch (e) {
    err = e && e.name === 'AbortError' ? '请求超时（8 秒）' : (e && e.message ? e.message : String(e));
  } finally { UI._envLoading = false; }
  if (data && data.proxy) { UI.env = data; UI._envErr = ''; }
  else { UI._envErr = err || '返回数据缺少 proxy 字段'; UI._envFailAt = Date.now(); }
  renderEnvBox($('#home-env'));
}

/* ---------------------------------------------------------------- 流量图 */
function drawChart() {
  const c = $('#chart'); if (!c) return;
  // 首帧布局可能还没算完（clientHeight=0）：此时建缓冲区会把画布压扁并裁字，等下一帧再画
  if (!c.clientWidth || !c.clientHeight) {
    UI._chartTry = (UI._chartTry || 0) + 1;
    if (UI._chartTry <= 20) requestAnimationFrame(() => { if ($('#chart')) drawChart(); });
    return;
  }
  UI._chartTry = 0;
  const dpr = window.devicePixelRatio || 1, W = c.clientWidth, H = c.clientHeight;
  if (c.width !== Math.round(W * dpr) || c.height !== Math.round(H * dpr)) { c.width = Math.round(W * dpr); c.height = Math.round(H * dpr); }
  const ctx = c.getContext('2d'); ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
  const css = getComputedStyle(document.documentElement);
  const colLine = css.getPropertyValue('--line').trim(), colUp = css.getPropertyValue('--ok').trim(), colDown = css.getPropertyValue('--acc').trim(), colMut = css.getPropertyValue('--mut').trim();
  const running = !!(UI.status && UI.status.running);
  const data = UI.traffic.slice(-120);
  const pk = $('#chart-peak');
  // 没有任何流量点时不再画一条贴着 64 KB/s 下限的假曲线，改为明确的空态
  if (!data.length) {
    if (pk) pk.textContent = '暂无流量';
    ctx.fillStyle = colMut; ctx.font = '12px "Microsoft YaHei", "Segoe UI", sans-serif'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    ctx.fillText('暂无流量', W / 2, H / 2);
    return;
  }
  const max = Math.max(1, ...data.map(p => Math.max(p.up || 0, p.down || 0)));
  ctx.strokeStyle = colLine; ctx.lineWidth = 1;
  for (let i = 1; i < 4; i++) { const y = Math.round(H * i / 4) + .5; ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke(); }
  const N = 120;
  const line = (key, color) => {
    ctx.beginPath();
    data.forEach((p, i) => { const x = W * (i + (N - data.length)) / (N - 1), y = H - 4 - (H - 8) * Math.min(1, (p[key] || 0) / max); i ? ctx.lineTo(x, y) : ctx.moveTo(x, y); });
    ctx.strokeStyle = color; ctx.lineWidth = 1.8; ctx.stroke();
    const lastX = W, firstX = W * (N - data.length) / (N - 1);
    ctx.lineTo(lastX, H); ctx.lineTo(firstX, H); ctx.closePath(); ctx.fillStyle = color + '1e'; ctx.fill();
  };
  line('down', colDown); line('up', colUp);
  if (pk) pk.textContent = '峰值 ' + fmtRate(max);
}
function manageStreams() {
  if (NOSSE) return;   // ?nosse=1：截图/DOM 校验用，不建 SSE
  const running = !!(UI.status && UI.status.running);
  if (running && !UI.sse && Date.now() - UI.sseTry > 5000) {
    UI.sseTry = Date.now();
    try {
      const es = new EventSource('/api/traffic'); UI.sse = es;
      es.onopen = () => { UI.sseTry = 0; };
      es.onmessage = ev => {
        let d; try { d = JSON.parse(ev.data); } catch (e) { return; }
        UI.traffic.push({ up: d.up || 0, down: d.down || 0 }); if (UI.traffic.length > 120) UI.traffic.shift();
        if (UI.page === 'home') { const dn = $('#rate-down'), up = $('#rate-up'); if (dn) dn.textContent = fmtRate(d.down); if (up) up.textContent = fmtRate(d.up); drawChart(); }
        paintHomeLive();
      };
      es.onerror = () => { es.close(); UI.sse = null; UI.sseTry = Date.now(); };
    } catch (e) { UI.sse = null; }
  }
  if (!running && UI.sse) { UI.sse.close(); UI.sse = null; UI.traffic = []; }
  if (UI.page === 'logs' && UI.logSource === 'core' && running && !UI.logSse && !UI.logPaused) startLogStream();
  if ((UI.page !== 'logs' || UI.logSource !== 'core' || !running) && UI.logSse) { UI.logSse.close(); UI.logSse = null; }
  if (UI.page === 'logs' && UI.logSource === 'error' && !UI.logPaused) {
    if (!UI.logTimer) UI.logTimer = setInterval(() => { if (UI.page === 'logs' && UI.logSource === 'error' && !UI.logPaused) loadErrorLog(); }, 3000);
  } else if (UI.logTimer) { clearInterval(UI.logTimer); UI.logTimer = null; }
}
function loadErrorLog() {
  return api('/api/log?source=error&n=500').then(r => {
    if (UI.page !== 'logs' || UI.logSource !== 'error') return;
    UI.logLines = (r.log || '').split('\n').filter(Boolean).slice(-500).map(l => ({ t: '', lv: 'error', m: l }));
    renderLogView();
  }).catch(() => {});
}
function startLogStream() {
  try {
    const es = new EventSource('/api/logs?level=' + UI.logLevel); UI.logSse = es;
    es.onmessage = ev => {
      let d; try { d = JSON.parse(ev.data); } catch (e) { return; }
      UI.logLines.push({ t: new Date().toLocaleTimeString('zh-CN', { hour12: false }), lv: d.type || 'info', m: d.payload || '' });
      if (UI.logLines.length > 600) UI.logLines.splice(0, UI.logLines.length - 600);
      appendLogLine(UI.logLines[UI.logLines.length - 1]);
    };
    es.onerror = () => { es.close(); UI.logSse = null; setTimeout(() => { if (UI.page === 'logs') manageStreams(); }, 4000); };
  } catch (e) { UI.logSse = null; }
}
function logRowHtml(n) { return '<div class="l"><span class="t">' + esc(n.t) + '</span><span class="lv ' + n.lv + '">' + n.lv + '</span><span>' + esc(n.m) + '</span></div>'; }
function logVisible() {                     // 级别阈值 + 关键字过滤后的可见行
  const th = lvRank(UI.logLevel), f = UI.logFilter;
  return UI.logLines.map(normLog).filter(n => lvRank(n.lv) >= th && (!f || (n.lv + ' ' + n.m).toLowerCase().includes(f)));
}
function updateLogCount(shown) {
  const el = $('#log-count'); if (!el) return;
  const total = UI.logLines.length, m = shown === undefined ? logVisible().length : shown;
  el.textContent = '共 ' + total + ' 行 · 当前显示 ' + m + ' 行' + (UI.logFilter ? '（关键字命中 ' + m + ' 行）' : '') + (UI.logPaused ? ' · 已暂停接收' : '');
}
function renderLogView() {                   // 整表重绘：切级别 / 改关键字 / 清空 / 暂停恢复都用它
  const box = $('#logbox'); if (!box) return;
  const rows = logVisible();
  box.innerHTML = rows.length ? rows.map(logRowHtml).join('') : '<div class="mut">没有符合当前级别与关键字的日志行。</div>';
  if (UI.logAuto) box.scrollTop = box.scrollHeight;
  updateLogCount(rows.length);
}
function appendLogLine(l) {
  const box = $('#logbox'); if (!box || UI.logPaused) return;
  const n = normLog(l);
  if (lvRank(n.lv) < lvRank(UI.logLevel)) return;
  if (UI.logFilter && !(n.lv + ' ' + n.m).toLowerCase().includes(UI.logFilter)) return;
  box.insertAdjacentHTML('beforeend', logRowHtml(n));
  while (box.children.length > 600) box.removeChild(box.firstChild);
  if (UI.logAuto) box.scrollTop = box.scrollHeight;
  updateLogCount();
}

/* ---------------------------------------------------------------- 代理 */
function chipHtml(n, sel, pinned, clickable, group) {
  return `<div class="chip ${n.name === sel ? 'sel' : ''} ${!n.alive ? 'dead' : ''} ${clickable ? '' : 'pseudo'}" data-act="select" data-name="${esc(n.name)}"${group ? ` data-group="${esc(group)}"` : ''} title="${esc(n.name)} · ${esc(n.type || '')}${clickable ? '' : ' · 自动组不可手选'}">
    <div class="nm">${esc(groupLabelZh(n.name))}</div><span class="dl ${dlClass(n)}">${dlText(n)}</span>${n.name === pinned ? '<span class="pin">📌</span>' : ''}</div>`;
}
async function renderProxies(light) {
  const s = UI.status; const el = pg('proxies'); if (!s) return;
  if (!light) {
    el.innerHTML = `<div class="toolbar">
      <input class="input" id="proxy-filter" placeholder="筛选节点名…" value="${esc(UI.filter)}">
      <label class="check"><input type="checkbox" id="proxy-dead" ${UI.showDead ? 'checked' : ''}> 显示不可用</label>
      <span class="mut" style="font-size:12px">延迟色标：绿 ≤300ms · 黄 ≤800ms · 红 >800ms · 灰 超时/未测</span>
      <span class="mut" style="margin-left:auto;font-size:12px" id="proxy-count"></span></div>
      <div id="groups"><div class="empty">${s.running ? '加载节点…' : '内核未运行，启动后显示节点。'}</div></div>`;
    $('#proxy-filter').addEventListener('input', e => { UI.filter = e.target.value.trim().toLowerCase(); renderGroups(); });
    $('#proxy-filter').addEventListener('keydown', e => { if (e.key === 'Escape') { e.target.value = ''; UI.filter = ''; renderGroups(); } });
    $('#proxy-dead').addEventListener('change', e => { UI.showDead = e.target.checked; prefSet('showDead', e.target.checked ? '1' : '0'); renderGroups(); });
    if (s.running) await loadNodes();
  }
  renderGroups();
}
function renderGroups() {
  const s = UI.status, box = $('#groups'); if (!box) return;
  if (!s.running) { box.innerHTML = '<div class="empty">内核未运行，启动后显示节点。</div>'; return; }
  // 2026-12-23 性能：原来每 6 秒无条件把 472 个节点 chip 整表重建（innerHTML 全量替换），
  // 数据没变也重建，点按钮/滚动时明显卡。现在先算签名，没变就只更新计数。
  const sig = [UI.filter, UI.showDead ? 1 : 0, s.pinned || '', s.global_pinned || '', s.selected || '', s.global_selected || '',
    JSON.stringify(UI.closed || {}), s.nodes_alive,
    (UI.groups || []).map(g => g.name + '=' + (g.now || '') + '/' + ((g.all || []).length)).join(','),
    (UI.nodes || []).map(n => n.name + (n.alive ? '+' : '-') + (n.delay || 0)).join(',')].join('|');
  const nodes = UI.nodes.filter(n => (!UI.filter || n.name.toLowerCase().includes(UI.filter)) && (UI.showDead || n.alive));
  const cnt = $('#proxy-count'); if (cnt) cnt.textContent = '显示 ' + nodes.length + ' / ' + UI.nodes.length + ' 节点 · 存活 ' + s.nodes_alive;
  if (sig === UI.groupsSig && box.children.length) return;
  UI.groupsSig = sig;
  if (!UI.groups.length) { box.innerHTML = '<div class="empty">读取策略组失败，稍后自动重试。</div>'; return; }
  let h = '';
  const isAIGroup = g0 => g0.name === 'AI', isGlobalGroup = g0 => g0.name === 'PROXY';
  const gnames = new Set(UI.groups.map(x => x.name));
  // 代理页分组卡片顺序：AI 主组排最前，其余保持内核顺序
  const GOP = ['AI'];
  const ordered = UI.groups.slice().sort((a, b) => {
    const ia = GOP.indexOf(a.name), ib = GOP.indexOf(b.name);
    return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
  });
  for (const g of ordered) {
    if (BUILTIN.has(g.name)) continue;
    const isAI = isAIGroup(g), isGlobal = isGlobalGroup(g), isAuto = g.type === 'URLTest' || g.type === 'Fallback';
    const closed = UI.closed[g.name];
    const pseudo = isAI ? [{ name: 'AUTO', type: 'url-test', alive: true, delay: (UI.nodes.find(n => n.name === g.now) || {}).delay || 0 }, { name: 'FALLBACK', type: 'fallback', alive: true, delay: 0 }, { name: 'DIRECT', type: 'direct', alive: true, delay: 0 }]
      : isGlobal ? [{ name: 'PROXY-AUTO', type: 'url-test', alive: true, delay: (UI.nodes.find(n => n.name === g.now) || {}).delay || 0 }, { name: 'PROXY-FALLBACK', type: 'fallback', alive: true, delay: 0 }, { name: 'AUTO', type: 'url-test', alive: true, delay: 0 }, { name: 'DIRECT', type: 'direct', alive: true, delay: 0 }] : [];
    const sel = g.now;
    let chips = '';
    if (isAI) chips = '<div class="pseudo-row">' + pseudo.map(p => `<div class="chip pseudo ${sel === p.name ? 'sel' : ''}" data-act="select" data-name="${p.name}" title="${p.name === 'AUTO' ? '自动测速：始终用延迟最低的存活节点' : p.name === 'FALLBACK' ? '故障切换：按顺序用第一个存活的节点' : 'DIRECT：不走代理'}"><div class="nm">${groupLabelZh(p.name)}${p.name === 'AUTO' && g.now === 'AUTO' ? ' → ' + esc((s.selected || '')) : ''}</div><span class="dl ${p.name === 'DIRECT' ? 'x' : 'g'}">${p.delay ? p.delay : ''}</span>${s.pinned === p.name ? '<span class="pin">📌</span>' : ''}</div>`).join('') + '</div>' + nodes.map(n => chipHtml(n, sel, s.pinned, true)).join('');
    else if (isGlobal) chips = '<div class="pseudo-row">' + pseudo.map(p => `<div class="chip pseudo ${sel === p.name ? 'sel' : ''}" data-act="select" data-name="${p.name}" data-group="PROXY" title="${p.name === 'PROXY-AUTO' ? '外网自动测速' : p.name === 'PROXY-FALLBACK' ? '外网故障切换' : p.name === 'AUTO' ? '复用 AI 组自动选择' : 'DIRECT：不走代理'}"><div class="nm">${groupLabelZh(p.name)}${p.name === 'PROXY-AUTO' && g.now === 'PROXY-AUTO' ? ' → ' + esc((s.global_selected || '')) : ''}</div><span class="dl ${p.name === 'DIRECT' ? 'x' : 'g'}">${p.delay ? p.delay : ''}</span>${s.global_pinned === p.name ? '<span class="pin">📌</span>' : ''}</div>`).join('') + '</div>' + nodes.map(n => chipHtml(n, sel, s.global_pinned, true, 'PROXY')).join('');
    else {
      // 组内成员可能是别的策略组（如 AI → AI-JP / AI-US 池）：一起渲染成可点 chip
      const subChips = (g.all || []).filter(n => gnames.has(n) && n !== g.name).map(n => {
        const sub = UI.groups.find(x => x.name === n) || {};
        return `<div class="chip pseudo ${sel === n ? 'sel' : ''}" data-act="select" data-name="${esc(n)}" data-group="${esc(g.name)}" title="${esc(groupLabelZh(n))} · ${TYPES[sub.type] || ''}（当前 ${esc(sub.now || '—')}）"><div class="nm">${esc(groupLabelZh(n))}</div><span class="dl g">${sub.now && sub.now !== n ? '→' : ''}</span></div>`;
      }).join('');
      chips = subChips + (nodes.filter(n => g.all.includes(n.name)).map(n => chipHtml(n, sel, s.pinned, false)).join('') || (subChips ? '' : '<div class="mut" style="font-size:12px">该组没有匹配的节点</div>'));
    }
    h += `<div class="group ${closed ? 'closed' : ''}" data-group="${esc(g.name)}">
      <div class="group-head" data-act="group-toggle" data-name="${esc(g.name)}">
        <span class="caret">▾</span><span class="nm">${esc(groupLabelZh(g.name))}</span><span class="tp">${TYPES[g.type] || esc(g.type)}</span>
        <span class="now">当前 <b>${esc(groupLabelZh(g.now) || '—')}</b></span>
        <span class="right">${isAuto ? '<span class="pill">自动</span>' : ''}<span class="mut" style="font-size:12px">${g.all.length} 个候选</span></span>
      </div>
      <div class="group-body"><div class="chips">${chips}</div></div></div>`;
  }
  box.innerHTML = h;
}

/* ---------------------------------------------------------------- 订阅 */
function userinfoHtml(ui) {
  if (!ui || !ui.total) return ui && ui.expire ? '<span class="badge">到期 ' + esc(new Date(ui.expire * 1000).toLocaleDateString('zh-CN')) + '</span>' : '';
  const used = (ui.upload || 0) + (ui.download || 0), pct = Math.min(100, used / ui.total * 100);
  const days = ui.expire ? Math.ceil((ui.expire * 1000 - Date.now()) / 86400000) : null;
  return `<div class="prof-traffic"><div class="bar"><i style="width:${pct.toFixed(1)}%;background:${pct > 90 ? 'var(--bad)' : pct > 75 ? 'var(--warn)' : 'var(--ok)'}"></i></div>
    <span class="mut" style="font-size:12px">${fmtB(used)} / ${fmtB(ui.total)}${days !== null ? ' · 剩 ' + days + ' 天' : ''}</span></div>`;
}
async function renderCustom(light) {
  const box = $('#custom-card'); if (!box) return;
  const r = await api('/api/custom');
  UI.custom = r.nodes || [];
  if (!UI.custom.length) {
    box.innerHTML = `<div class="card"><h2>自建节点 <span class="right"><button class="btn sm primary" data-act="customadd-open">+ 添加</button></span></h2>
      <div class="mut" style="font-size:12px">还没有自建节点。贴一条分享链接即可（VPS 自建 / 机场单节点），支持 ss:// vmess:// vless:// trojan:// hysteria2:// —— 自建节点排在所有免费节点之前，AI 与外网组优先使用。</div></div>`;
    return;
  }
  const all = UI.custom, limit = 8, open = !!UI.customOpen;
  const shown = open ? all : all.slice(0, limit);
  const more = all.length > limit ? `<div class="custom-more"><button class="btn sm" data-act="custom-toggle">${open ? '收起' : '展开全部 ' + all.length + ' 个'}</button></div>` : '';
  box.innerHTML = `<div class="card"><h2>自建节点 <span class="right"><span class="pill on">${all.length} 个</span><button class="btn sm" data-act="customclean" title="删除当前延迟测速未通过（死）的自建节点；内核未在跑或未加载的不动">清死节点</button><button class="btn sm primary" data-act="customadd-open">+ 添加</button></span></h2>
    <div class="mut" style="font-size:12px;margin-bottom:10px">排在所有免费节点之前；AI / 外网自动组优先用它。</div>
    <div class="chips custom-chips">${shown.map(n => {
      const dl = n.delay && n.delay > 0 ? `<span class="dl ${n.delay <= 300 ? 'g' : n.delay <= 800 ? 'y' : 'r'}">${n.delay}</span>` : '';
      return `<div class="chip custom"><div class="nm"><b title="${esc(n.name)}">${esc(n.name)}</b><span class="mut" title="${esc(n.type + ' · ' + n.server + ':' + n.port)}">${esc(n.type)} · ${esc(n.server)}:${esc(n.port)}</span></div>${dl}<button class="btn sm danger chip-del" data-act="customrm" data-index="${n.index}" data-name="${esc(n.name)}">删除</button></div>`;
    }).join('')}</div>${more}</div>`;
}
function openCustomDialog() {
  modal('添加自建节点',
    `<div class="mut" style="margin-bottom:10px;font-size:12px">每行一条分享链接；支持 <code>ss://</code> <code>vmess://</code> <code>vless://</code>（含 Reality）<code>trojan://</code> <code>hysteria2://</code> / <code>hy2://</code>。解析失败的行为自动跳过。VPS 自建参考：服务端装 xray/sing-box 后输出 share link，贴进来即可。</div>
     <div class="row" style="align-items:stretch;flex-direction:column"><textarea class="input w" id="custom-links" rows="5" placeholder="vless://uuid@1.2.3.4:443?security=tls&sni=…&type=ws#大阪-Oracle"></textarea>
     <input class="input w" id="custom-name" placeholder="名称（可选，仅单条链接时生效）"></div>`,
    '<button class="btn" data-act="modal-close">取消</button><button class="btn primary" data-act="customadd">解析并添加</button>');
  setTimeout(() => { const t = $('#custom-links'); if (t) t.focus(); }, 50);
}
function openTargetDialog(group) {
  modal('添加验证目标 · ' + (group === 'global' ? '外网通用站' : 'AI 端点'),
    `<div class="mut" style="margin-bottom:10px;font-size:12px">HTTP/HTTPS 地址。${group === 'global' ? '外网组目标走 PROXY 组代理（不挑地区，香港节点也能过）。' : 'AI 组目标走 AI 组代理，出口地区被拒的节点会判定不可用。'}标「参与判定」的目标会进入优选/看门狗口径。</div>
      <div class="row"><input class="input" id="tg-name" placeholder="名称（如 Grok）"><input class="input" id="tg-url" placeholder="https://grok.com/"></div>
      <label class="chkrow"><input type="checkbox" id="tg-core"><span>参与节点判定（优选与看门狗）</span></label>`,
    '<button class="btn" data-act="modal-close">取消</button><button class="btn primary" data-act="tg-save">保存</button>');
  UI_tgGroup = group;
  setTimeout(() => { const t = $('#tg-url'); if (t) t.focus(); }, 50);
}
async function renderProfiles(light) {
  const s = UI.status; const el = pg('profiles'); if (!s) return;
  if (!light) {
    el.innerHTML = `<div id="custom-card" style="margin-bottom:14px"></div><div id="repo-card"></div><div class="prof" id="prof-list" style="margin-top:14px"></div>`;
    loadManifest();
    renderCustom();
  }
  const list = $('#prof-list'); if (!list) return;
  const subs = s.subs || [];
  if (!subs.length) { list.innerHTML = '<div class="empty">还没有订阅源。点右上角「添加订阅」，或从下方节点仓库一键添加。</div>'; return; }
  list.innerHTML = subs.map(sb => {
    const repo = (sb.url || '').indexOf('NJjojoj/clash-sub') >= 0;
    const h = sb.health || {};
    const hbits = [];
    if (h.last_ok) hbits.push('上次成功 ' + esc(h.last_ok));
    if (h.elapsed != null) hbits.push('耗时 ' + h.elapsed + 's');
    if (h.dedupe_skipped) hbits.push('去重跳过 ' + h.dedupe_skipped);
    if (h.fail_streak) hbits.push('连续失败 ' + h.fail_streak + ' 次');
    const healthLine = (hbits.length || h.last_err || sb.auto_disabled)
      ? `<div class="prof-meta" style="margin-top:4px">${hbits.map(x => '<span>' + x + '</span>').join('')}${sb.auto_disabled ? '<span class="badge bad" title="' + esc(sb.disabled_reason || '') + '">自动禁用</span>' : ''}${h.last_err ? '<span class="mut" title="' + esc(h.last_err) + '">错误 ' + esc(String(h.last_err).slice(0, 60)) + '</span>' : ''}</div>`
      : '';
    return `<div class="card prof ${sb.enabled ? '' : 'disabled'}" data-sub="${esc(sb.name)}">
      <div class="prof-head"><span class="dot ${sb.enabled ? 'on' : ''}"></span><b>${esc(sb.name)}</b>${repo ? '<span class="badge acc">节点仓库</span>' : ''}<span class="badge ${sb.enabled ? 'on' : ''}">${sb.enabled ? '启用' : '停用'}</span>
        <span style="margin-left:auto"><button class="switch ${sb.enabled ? 'on' : ''}" data-act="subtoggle" data-name="${esc(sb.name)}" data-on="${sb.enabled ? '0' : '1'}"></button></span></div>
      <div class="prof-url">${esc(sb.url)}</div>
      <div class="prof-meta"><span>节点 <b>${sb.count || 0}</b></span><span>更新 ${esc(sb.cached || '—')}</span><span>通道 ${esc(sb.via || '—')}</span></div>
      ${healthLine}
      ${userinfoHtml(sb.userinfo)}
      <div class="prof-foot"><button class="btn sm" data-act="subupdate-one" data-name="${esc(sb.name)}">更新</button>${sb.auto_disabled ? `<button class="btn sm primary" data-act="subtoggle" data-name="${esc(sb.name)}" data-on="1">重新启用</button>` : ''}<button class="btn sm" data-act="copy" data-copy="${esc(sb.url)}">复制链接</button>${repo ? '' : '<button class="btn sm" data-act="subadd-open" data-name="' + esc(sb.name) + '" data-url="' + esc(sb.url) + '">编辑</button>'}<button class="btn sm danger" data-act="subrm" data-name="${esc(sb.name)}">删除</button></div>
    </div>`;
  }).join('');
}
async function loadManifest() {
  const box = $('#repo-card'); if (!box) return;
  const r = await api('/api/manifest'); UI.manifest = r;
  const m = r.manifest;
  if (!m) { box.innerHTML = `<div class="card"><h2>节点仓库 <span class="right"><a href="${esc(r.repo)}" target="_blank" rel="noopener">${esc(r.repo.replace('https://github.com/', 'github.com/'))}</a><button class="btn sm" data-act="manifest-refresh">刷新</button></span></h2><div class="mut">${esc(r.err || '读取 manifest 失败')}</div></div>`; return; }
  const have = new Set((r.subs || []).map(x => (x && x.url) || x));
  const mainFile = (m.files && m.files.main) || 'clash-verified.yaml';
  const mainCnt = (m.total || 0) + ' 节点 · ' + (m.encrypted || 0) + ' 加密';
  const regionLine = Object.entries(m.by_country || {}).sort((a, b) => b[1] - a[1]).map(([cc, n]) => cc + ' ' + n).join(' · ');
  const files = [[mainFile, '精选节点', mainCnt]];
  box.innerHTML = `<div class="card"><h2>节点仓库 <span class="right"><a href="${esc(r.repo)}" target="_blank" rel="noopener">${esc(r.repo.replace('https://github.com/', 'github.com/'))}</a><span class="pill on">更新 ${esc(m.updated_at || '—')}</span><button class="btn sm" data-act="manifest-refresh">刷新</button></span></h2>
    <div class="mut" style="font-size:12px;margin-bottom:10px">GitHub Actions 每 3 小时：免费源 → mihomo 测活 → 外网复验。订阅就是这里的文件，软件「更新订阅」= 拉最新产物。香港节点已被排除（AI 服务对港区出口返回 400）。</div>
    <div class="chips" style="grid-template-columns:repeat(auto-fill,minmax(260px,1fr))">${files.map(([fn, title, cnt]) => { const on = have.has(r.repo + fn); return `<div class="chip ${on ? 'sel' : ''}" style="cursor:default"><div class="nm"><b>${esc(title)}</b><br><span class="mut">${esc(fn)} · ${esc(cnt)}</span></div>${on ? '<span class="pill on">已添加</span>' : `<button class="btn sm primary" data-act="repoadd" data-file="${esc(fn)}">添加</button>`}</div>`; }).join('')}</div>
    ${regionLine ? '<div class="mut" style="font-size:12px;margin-top:8px">地区分布：' + esc(regionLine) + '</div>' : ''}</div>`;
}

/* ---------------------------------------------------------------- 连接 */
async function loadConns() {
  if (!UI.status || !UI.status.running) { UI.conns = null; return; }
  UI.conns = await api('/api/connections');
}
async function renderConnections(light) {
  const s = UI.status; const el = pg('connections'); if (!s) return;
  if (!light) {
    el.innerHTML = `<div class="toolbar"><input class="input" id="conn-filter" placeholder="筛选主机 / 进程 / 规则…" value="${esc(UI.connFilter)}">
      <div class="seg mini" id="conn-sort">${[['down', '按流量'], ['time', '按时间']].map(([v, n]) => '<button data-act="conn-sort" data-val="' + v + '" class="' + (UI.connSort === v ? 'active' : '') + '">' + n + '</button>').join('')}</div>
      <span class="mut" style="font-size:12px">只显示经过 aiproxy 内核（127.0.0.1:${s.port}）的连接；规则模式下国内站点直连，不经过内核。</span></div>
      <div class="card" style="padding:12px"><div class="stat" id="conn-stat"></div></div>
      <div class="table-wrap" style="margin-top:12px;max-height:calc(100vh - 270px)"><table class="tbl conn-tbl"><thead><tr><th>主机</th><th>网络</th><th>进程</th><th>规则</th><th>链路</th><th class="d">↓</th><th class="d">↑</th><th class="d">已连接</th><th></th></tr></thead><tbody id="conn-body"></tbody></table></div>`;
    $('#conn-filter').addEventListener('input', e => { UI.connFilter = e.target.value.trim().toLowerCase(); renderConnRows(); });
    if (s.running) await loadConns();
  }
  renderConnRows();
}
function renderConnRows() {
  const body = $('#conn-body'), st = $('#conn-stat'); if (!body) return;
  const c = UI.conns;
  if (!c) { body.innerHTML = '<tr><td colspan="9" class="mut">' + (UI.status && UI.status.running ? '加载中…' : '内核未运行') + '</td></tr>'; if (st) st.innerHTML = ''; return; }
  let rows = (c.connections || []).filter(x => !UI.closed[x.id]);
  if (UI.connFilter) rows = rows.filter(x => { const md = x.metadata || {}; return [md.host, md.destinationIP, md.process, x.rule, x.rulePayload, (x.chains || []).join('>')].join(' ').toLowerCase().includes(UI.connFilter); });
  rows.sort((a, b) => (UI.connSort === 'down' ? (b.download - a.download) : (a.start > b.start ? -1 : 1)));
  if (st) st.innerHTML = `<div class="s"><b>${rows.length}</b><span>活动连接</span></div><div class="s"><b>${fmtB(c.downloadTotal)}</b><span>累计下载</span></div><div class="s"><b>${fmtB(c.uploadTotal)}</b><span>累计上传</span></div>`;
  if (!rows.length) { body.innerHTML = '<tr><td colspan="9" class="mut">暂无连接。用环境变量或系统代理让程序经过 127.0.0.1:' + (UI.status.port) + ' 后这里会出现记录。</td></tr>'; return; }
  body.innerHTML = rows.map(x => {
    const md = x.metadata || {};
    const host = md.host || md.destinationIP || '';
    const chain = (x.chains || []).slice().reverse().join(' → ');
    const viaAI = (x.chains || []).some(n => UI.nodes.find(k => k.name === n)) || chain.includes('AI');
    return `<tr><td class="w" title="${esc(host)}">${esc(host)}${md.destinationPort ? '<span class="mut">:' + esc(md.destinationPort) + '</span>' : ''}</td><td>${esc(md.network || '')}</td><td class="w">${esc(md.process || '—')}</td><td><span class="pill ${viaAI ? 'acc' : 'on'}">${esc(x.rule || '')}${x.rulePayload ? ' · ' + esc(x.rulePayload) : ''}</span></td><td class="w">${esc(chain)}</td><td class="d">${fmtB(x.download)}</td><td class="d">${fmtB(x.upload)}</td><td class="d mut">${durSince(x.start)}</td><td><button class="icon-btn" data-act="connclose" data-id="${esc(x.id)}" title="断开">✕</button></td></tr>`;
  }).join('');
}

/* ---------------------------------------------------------------- 规则 */
async function renderRules(light) {
  const s = UI.status; const el = pg('rules'); if (!s) return;
  if (!light) {
    el.innerHTML = `<div class="toolbar"><input class="input" id="rule-filter" placeholder="筛选域名 / 规则…" value="${esc(UI.ruleFilter)}"><span class="mut" style="font-size:12px">匹配顺序：国内直连例外 → AI 域名（AI 组）→ GEOIP CN → DIRECT → 其余 DIRECT。Google 网页清单单独放 <code>rules/google-domains.txt</code>。</span><span class="mut" style="margin-left:auto;font-size:12px" id="rule-count"></span></div>
      <div class="table-wrap" style="max-height:calc(100vh - 220px)"><table class="tbl rules-tbl"><thead><tr><th>#</th><th>类型</th><th>匹配</th><th>出站</th></tr></thead><tbody id="rule-body"></tbody></table></div>`;
    $('#rule-filter').addEventListener('input', e => { UI.ruleFilter = e.target.value.trim().toLowerCase(); renderRuleRows(); });
    UI.rules = null;
    if (s.running) {
      const body = $('#rule-body'); if (body) body.innerHTML = '<tr><td colspan="4" class="mut">加载中…</td></tr>';
      const r = await api('/api/rules'); UI.rules = r.rules || [];
    } else { UI.rules = buildRulesPreview(); }
  }
  renderRuleRows();
}
function buildRulesPreview() {
  return [{ type: 'DomainSuffix', payload: '（内核未运行，仅示意）AI 域名列表', proxy: 'AI' }, { type: 'GeoSite', payload: 'cn', proxy: 'DIRECT' }, { type: 'GeoIP', payload: 'CN', proxy: 'DIRECT' }, { type: 'Match', payload: '', proxy: 'DIRECT' }];
}
function renderRuleRows() {
  const body = $('#rule-body'); if (!body) return;
  let rows = UI.rules || [];
  const total = rows.length;
  if (UI.ruleFilter) rows = rows.filter(r => (r.type + ' ' + r.payload + ' ' + r.proxy).toLowerCase().includes(UI.ruleFilter));
  const cnt = $('#rule-count'); if (cnt) cnt.textContent = UI.ruleFilter ? ('命中 ' + rows.length + ' / 共 ' + total + ' 条') : ('共 ' + total + ' 条');
  if (!rows.length) { body.innerHTML = '<tr><td colspan="4" class="mut">无匹配规则</td></tr>'; return; }
  body.innerHTML = rows.map((r, i) => `<tr><td class="mut">${i + 1}</td><td><code>${esc(r.type)}</code></td><td class="w" title="${esc(r.payload || '*')}">${esc(r.payload || '*')}</td><td><span class="pill ${r.proxy === 'DIRECT' ? 'on' : 'acc'}">${esc(r.proxy)}</span></td></tr>`).join('');
}
async function openRulesEditor(file) {
  const g = file === 'google';
  const r = await fetch('/api/rules-file' + (g ? '?file=google' : ''), { headers: reqHeaders(false) }); const text = await r.text();
  const name = g ? 'google-domains.txt' : 'ai-domains.txt';
  const hint = g
    ? '本表只放 Google 网页域名：<code>@AI 域名</code> 走 AI 组。与 <code>ai-domains.txt</code> 分开维护，国内直连例外仍在主表。'
    : '每行一个域名（后缀匹配，含子域名）；<code>#</code> 开头为注释；<code>@DIRECT 域名</code> 强制直连，<code>@AI 域名</code> 走 AI 组。Google 网页清单在「编辑 Google 网页表」里。';
  modal(g ? '编辑 Google 网页表' : '编辑 AI 域名列表', `<div class="mut" style="margin-bottom:8px;font-size:12px">${hint} 保存后自动备份旧文件为 <code>${name}.bak</code> 并重载配置。只影响这些域名走代理，国内站点不受影响。</div><textarea class="input w" id="rules-text" data-file="${g ? 'google' : ''}" spellcheck="false">${esc(text)}</textarea>`,
    '<button class="btn" data-act="modal-close">取消</button><button class="btn primary" data-act="rules-save">保存并重载</button>');
}

/* ---------------------------------------------------------------- 日志 */
function renderLogs(light) {
  const el = pg('logs');
  if (light && $('#logbox')) return;
  el.innerHTML = `<div class="toolbar">
      <input class="input" id="log-filter" placeholder="筛选关键字…" value="${esc(UI.logFilter)}">
      <span class="mut" style="font-size:12px">${UI.logSource === 'error' ? '关键路径异常与失败记录，完整日志在 logs\\error.log（每 3 秒刷新）。' : '级别在右上角切换：trace &lt; debug &lt; info &lt; warning &lt; error，选 info 显示 info 及以上；完整日志在 logs\\mihomo.log。'}</span>
      <span class="mut" style="margin-left:auto;font-size:12px" id="log-count"></span></div>
    <div class="logbox" id="logbox"></div>
    <div class="mut" style="font-size:12px;margin-top:8px"><label class="check"><input type="checkbox" id="log-auto" ${UI.logAuto ? 'checked' : ''}> 自动滚动</label></div>`;
  const box = $('#logbox');
  if (!UI.logLines.length) {
    if (UI.logSource === 'error') {
      loadErrorLog();
    } else {
      api('/api/log?n=200').then(r => {
        if (UI.page !== 'logs' || !box || UI.logSource !== 'core') return;
        UI.logLines = (r.log || '').split('\n').filter(Boolean).slice(-200).map(l => ({ t: '', lv: 'info', m: l }));
        renderLogView();
      }).catch(() => renderLogView());
    }
  } else renderLogView();
  $('#log-filter').addEventListener('input', e => { UI.logFilter = e.target.value.trim().toLowerCase(); renderLogView(); });
  $('#log-auto').addEventListener('change', e => { UI.logAuto = e.target.checked; });
  box.addEventListener('scroll', () => { UI.logAuto = box.scrollTop + box.clientHeight >= box.scrollHeight - 8; });
  manageStreams();
}

/* ---------------------------------------------------------------- 设置 */
async function renderSettings(light) {
  const s = UI.status; const el = pg('settings'); if (!s) return;
  const st0 = s.settings || {}, tn = s.tun || {}, dn = s.dns || {};
  const sig = [s.autostart, s.sysproxy.enabled, s.busy, tn.enabled, tn.active, tn.stack, dn.fake_ip, (dn.nameserver || []).join(','),
    JSON.stringify(st0.rule_sets || {}), st0.final, (st0.exclude_types || []).join(','), (st0.exclude_regions || []).join(','),
    st0.theme, st0.log_level, st0.port, st0.api_port, st0.web_port, st0.test_url, st0.watch_interval,
    st0.close_action, st0.cache_auto_clean, st0.ai_region_lock || '', (st0.global_region_prefer || []).join(',')].join('|');
  if (light && el.dataset.sig === sig) return;
  el.dataset.sig = sig;
  const st = s.settings || {}, sp = s.sysproxy || {}, uu = updateInfo(s.update);
  const types = ['http', 'socks5', 'ss', 'ssr', 'vmess', 'vless', 'trojan', 'hysteria2', 'tuic', 'snell', 'wireguard', 'anytls'];
  const ex = st.exclude_types || [], rg = st.exclude_regions || [];
  el.innerHTML = `<div class="set-cols">
    <div class="set-col">
    <div class="card"><h2>端口</h2>
      <div class="set-row"><div class="t"><b>混合代理端口</b><span>HTTP + SOCKS5 同端口，仅监听 127.0.0.1</span></div><input class="input" id="set-port" type="number" value="${esc(st.port)}"></div>
      <div class="set-row"><div class="t"><b>内核 API 端口</b><span>external-controller，仅本机</span></div><input class="input" id="set-api" type="number" value="${esc(st.api_port)}"></div>
      <div class="set-row"><div class="t"><b>控制台端口</b><span>本页面</span></div><input class="input" id="set-web" type="number" value="${esc(st.web_port)}"></div>
      <div class="set-row"><div class="t"><b>测速 URL</b><span>节点延迟测试目标</span></div><input class="input" id="set-testurl" value="${esc(st.test_url)}"></div>
      <div class="set-row"><div class="t"><b>看门狗间隔</b><span>秒。每轮验证 AI 可用性，连续 2 次失败自动换节点</span></div><input class="input" id="set-watch" type="number" min="60" value="${esc(st.watch_interval || s.watch_interval || 300)}"></div>
      <div class="set-row"><div class="t"><b>日志级别</b></div><div class="seg" id="set-loglevel">${['info', 'warning', 'error', 'debug'].map(l => `<button data-act="set-seg" data-key="log_level" data-val="${l}" class="${st.log_level === l ? 'active' : ''}">${l}</button>`).join('')}</div></div>
      <div class="set-row"><div class="t"><b>主题</b></div><div class="seg" id="set-theme">${[['system', '跟随系统'], ['light', '浅色'], ['dark', '深色']].map(([v, n]) => `<button data-act="set-seg" data-key="theme" data-val="${v}" class="${(st.theme || 'system') === v ? 'active' : ''}">${n}</button>`).join('')}</div></div>
      <div class="row" style="margin-top:12px;justify-content:flex-end"><span class="mut" style="font-size:12px;margin-right:auto" id="set-msg">端口 / 测速 URL / 日志级别改动需重启内核</span><button class="btn primary" data-act="settings-save">保存设置</button></div>
    </div>
    <div class="card"><h2>接入环境变量</h2><div id="set-env"></div></div>
    <div class="card"><h2>维护与关于</h2>
      <div class="row"><button class="btn" data-act="reload">重载配置</button><button class="btn" data-act="check">连通检查</button><button class="btn" data-act="checkfull">完整检查</button><button class="btn" data-act="restart">重启内核</button></div>
      <div class="row" style="margin-top:10px"><button class="btn sm" data-act="open-dir" data-what="root">程序目录</button><button class="btn sm" data-act="open-dir" data-what="logs">日志目录</button><button class="btn sm" data-act="open-dir" data-what="run">运行目录</button><button class="btn sm" data-act="open-dir" data-what="rules">规则目录</button></div>
      <div class="about" style="margin-top:12px"><b>aiproxy</b> ${esc(s.app_label || s.app_version || '')} · 私人专用 · AI 专用代理 · 内核 mihomo ${esc(s.core_version)} · 控制台仿 Clash Verge Rev<br>源码仓库 <a href="${esc(s.repo)}" target="_blank" rel="noopener">${esc(s.repo)}</a> · 节点订阅 <a href="${esc(s.sub_repo || '')}" target="_blank" rel="noopener">${esc(s.sub_repo || '')}</a></div>
      <div class="set-row" style="margin-top:12px"><div class="t"><b>自更新</b><span>当前版本 ${esc(s.app_label || s.app_version || '—')}${uu.hasNew ? '；<span style="color:var(--ok)">有新版 ' + esc(uu.ver) + '（' + (uu.size ? Math.round(uu.size / 1048576) + ' MB' : '—') + '）</span>' : (uu.ver ? '；已是最新' : (uu.err ? '；检查失败（' + esc(String(uu.err).slice(0, 60)) + '）' : '；未检查'))}</span></div>
        <button class="btn sm" data-act="update-check" ${s.busy ? 'disabled' : ''}>检查更新</button>
        <button class="btn sm ${uu.hasNew ? 'primary' : ''}" data-act="update-apply" ${!uu.hasNew ? 'disabled' : ''}>应用更新</button>
      </div>
      <div class="set-row"><div class="t"><b>重启控制台</b><span>内核不中断，只重新拉起控制台窗口（应用新版本代码）</span></div><button class="btn sm" data-act="restart-console" ${s.busy ? 'disabled' : ''}>重启控制台</button></div>
    </div>
    </div>
    <div class="set-col">
      <div class="card"><h2>系统</h2>
        <div class="set-row"><div class="t"><b>系统代理</b><span>${sp.enabled ? (sp.mine ? '已由 aiproxy 接管 → 127.0.0.1:' + st.port + '。规则模式下国内站点仍直连。' : '被其它软件占用：' + esc(sp.owner || sp.server || '') + '，aiproxy 未改动它') : '关闭。浏览器 / 系统流量不经过代理，国内连接零影响'}</span></div><button class="switch ${sp.enabled && sp.mine ? 'on' : ''}" data-act="sysproxy" data-on="${sp.enabled && sp.mine ? '0' : '1'}"></button></div>
        <div class="set-row"><div class="t"><b>开机自启</b><span>登录后静默启动内核与看门狗（启动文件夹放快捷方式）</span></div><button class="switch ${s.autostart ? 'on' : ''}" data-act="autostart" data-on="${s.autostart ? '0' : '1'}"></button></div>
        <div class="set-row"><div class="t"><b>TUN 模式</b><span>${(s.tun && s.tun.enabled) ? '网络层虚拟网卡接管，所有应用（浏览器/Electron/Python）免配置走代理' : '关闭。仅开系统代理时，不读系统代理的应用不走代理；开 TUN 可覆盖全部应用（需管理员权限运行）'}</span></div><button class="switch ${(s.tun && s.tun.enabled) ? 'on' : ''}" data-act="tun-toggle" data-on="${(s.tun && s.tun.enabled) ? '0' : '1'}"></button>${(s.tun && s.tun.enabled && !s.tun.active && !s.admin) ? '<button class="btn sm" data-act="tun-elevate" title="弹出 UAC，以管理员身份重启控制台与内核">管理员重启</button>' : ''}</div>
        <div class="set-row"><div class="t"><b>TUN 协议栈</b><span>system 兼容性好 / gvisor 性能优 / mixed 均衡</span></div><div class="seg" id="set-tunstack">${[['system', 'system'], ['gvisor', 'gvisor'], ['mixed', 'mixed']].map(([v, n]) => `<button data-act="set-seg" data-key="tun_stack" data-val="${v}" class="${((s.tun && s.tun.stack) || 'system') === v ? 'active' : ''}">${n}</button>`).join('')}</div></div>
        <div class="set-row"><div class="t"><b>节点黑名单</b><span>验证失败自动拉黑；${Object.keys(s.bad || {}).length} 个</span></div><button class="btn sm" data-act="clearbad">清除</button></div>
        <div class="set-row"><div class="t"><b>吞吐测速</b><span>经当前节点下载 2 MB 测速</span></div><button class="btn sm" data-act="speed" ${s.running ? '' : 'disabled'}>测速</button></div>
      </div>
      <div class="card"><h2>节点过滤</h2>
        <div class="mut" style="font-size:12px;margin-bottom:8px">排除类型（不进 AI 池；勾选后点底部「保存设置」生效）</div>
        <div class="row" id="set-types">${types.map(t => `<button class="btn sm ${ex.includes(t) ? 'primary' : ''}" data-act="set-type" data-val="${t}">${t}</button>`).join('')}</div>
        <div class="mut" style="font-size:12px;margin:8px 0">排除地区（节点名含地区码；香港对 Google/OpenAI/Anthropic 返回 400，默认排除）</div>
        <div class="row" id="set-regions">${Object.entries(REGIONS).map(([c, n]) => `<button class="btn sm ${rg.includes(c) ? 'primary' : ''}" data-act="set-region" data-val="${c}">${n}</button>`).join('')}</div>
        <div class="mut" style="font-size:12px;margin:8px 0">AI 出口地区锁（2026-12-23 主人定：固定美国）。选了国家后，AUTO/FALLBACK 只在该国节点里选，程序优选时还会按真实出口国家码复核，名字写美国但出口是别国的不采用</div>
        <div class="row" id="set-lock">${[['', '不锁'], ['US', '🇺🇸 美国'], ['JP', '🇯🇵 日本'], ['SG', '🇸🇬 新加坡'], ['TW', '🇹🇼 台湾'], ['KR', '🇰🇷 韩国'], ['GB', '🇬🇧 英国'], ['DE', '🇩🇪 德国']].map(([c, n]) => `<button class="btn sm ${(st.ai_region_lock || '') === c ? 'primary' : ''}" data-act="set-lock" data-val="${c}">${n}</button>`).join('')}</div>
        <div class="set-row"><div class="t"><b>外网组地区偏好</b><span>按顺序优先选这些地区的节点（逗号分隔，如 HK,TW,JP,SG,US；留空 = 不偏好）</span></div><input class="input" id="set-gprefer" style="width:170px" value="${esc((st.global_region_prefer || []).join(','))}"></div>
      </div>
      <div class="card"><h2>路由规则</h2>
        <div class="mut" style="font-size:12px;margin-bottom:8px">哪些内容走代理。关一项即把对应规则从内核配置里移除。</div>
        <div class="set-row"><div class="t"><b>AI 域名走代理</b><span>ai-domains.txt 里的 Gemini/Claude/OpenAI/Copilot/Vega 等</span></div><button class="switch ${(st.rule_sets || {}).ai ? 'on' : ''}" data-act="rule-toggle" data-key="ai" data-on="${(st.rule_sets || {}).ai ? '0' : '1'}"></button></div>
        <div class="set-row"><div class="t"><b>外网通用站走代理</b><span>Google 搜索 / YouTube / GitHub / Telegram / 流媒体等 190 个站点</span></div><button class="switch ${(st.rule_sets || {}).global ? 'on' : ''}" data-act="rule-toggle" data-key="global" data-on="${(st.rule_sets || {}).global ? '0' : '1'}"></button></div>
        <div class="set-row"><div class="t"><b>拦截规则</b><span>广告 / 跟踪 / 恶意域名强制直连掉</span></div><button class="switch ${(st.rule_sets || {}).reject ? 'on' : ''}" data-act="rule-toggle" data-key="reject" data-on="${(st.rule_sets || {}).reject ? '0' : '1'}"></button></div>
        <div class="set-row"><div class="t"><b>最终默认</b><span>都不匹配时：DIRECT 国内直连 / PROXY 全部走代理</span></div><div class="seg" id="set-final">${[['DIRECT', 'DIRECT'], ['PROXY', 'PROXY']].map(([v, n]) => `<button data-act="set-seg" data-key="final" data-val="${v}" class="${(st.final || 'DIRECT') === v ? 'active' : ''}">${n}</button>`).join('')}</div></div>
        <div class="set-row"><div class="t"><b>控制台窗口</b><span>宽×高（像素），控制台窗口尺寸</span></div><input class="input" id="set-window" style="width:130px" value="${esc(st.window_size || '960,640')}"></div>
      </div>
      <div class="card"><h2>窗口与缓存</h2>
        <div class="set-row"><div class="t"><b>窗口 ✕ 行为</b><span>用系统标题栏的 ✕：退出控制台、代理继续运行（系统代理不断流）；要收进托盘请右键托盘图标 →「最小化到托盘」，再双击托盘图标或启动器恢复，全部退出用托盘菜单「退出程序（停代理）」</span></div><span class="pill mute">系统标题栏</span></div>
        <div class="set-row"><div class="t"><b>启动时自动清理浏览器缓存</b><span>控制台窗口用 Edge 内核（run\\edge-profile），会囤组件缓存；每次启动前自动清缓存，保留界面偏好</span></div><button class="switch ${st.cache_auto_clean !== false ? 'on' : ''}" data-act="cache-auto" data-on="${st.cache_auto_clean !== false ? '0' : '1'}"></button></div>
        <div class="set-row"><div class="t"><b>立即清理缓存</b><span>不用等下次启动，马上清一次（窗口开着时被占用的文件会跳过）</span></div><button class="btn sm" data-act="cache-clean">立即清理</button></div>
      </div>
    </div>
  </div>
`;
  renderEnvTable($('#set-env'));
  if (light) return;
}
const REGIONS = { HK: '🇭🇰 香港', MO: '🇲🇴 澳门', RU: '🇷🇺 俄罗斯' };
async function renderEnvTable(el) {
  if (!el) return;
  if (!UI.env) {
    el.innerHTML = envSkeletonHtml();
    let data = null, err = '';
    try {
      const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), 8000);
      const r = await fetch('/api/env', { signal: ctl.signal, headers: reqHeaders(false) }); clearTimeout(timer);
      if (!r.ok) throw new Error('HTTP ' + r.status);
      data = await r.json();
    } catch (e) { err = e && e.name === 'AbortError' ? '请求超时（8 秒）' : (e && e.message ? e.message : String(e)); }
    if (!data || !data.proxy) { el.innerHTML = '<div class="env-err"><span class="bad">读取接入方式失败：' + esc(err || '返回数据缺少 proxy 字段') + '</span><button class="btn sm" data-act="set-env-retry">重试</button></div>'; return; }
    UI.env = data;
  }
  const e = UI.env;
  const psHtml = String(e.ps || '').split('; ').map(esc).join(';<br>');
  const cmdHtml = String(e.cmd || '').split(' && ').map(esc).join(' &amp;&amp;<br>');
  el.innerHTML = `<div class="kv"><b>PowerShell</b><div><code class="copy" data-copy="${esc(e.ps)}" title="点击复制">${psHtml}</code></div>
    <b>CMD</b><div><code class="copy" data-copy="${esc(e.cmd)}" title="点击复制">${cmdHtml}</code></div>
    <b>SOCKS5</b><div><code class="copy" data-copy="${esc(e.socks)}" title="点击复制">${esc(e.socks)}</code></div>
    <b>PAC</b><div><code class="copy" data-copy="${esc(e.pac)}" title="点击复制">${esc(e.pac)}</code></div>
    <b>Git</b><div><code class="copy" data-copy="${esc(e.git)}" title="点击复制">${esc(e.git)}</code></div>
    <b>curl</b><div><code class="copy" data-copy="curl.exe --proxy ${esc(e.proxy)} https://gemini.google.com" title="点击复制">curl.exe --proxy ${esc(e.proxy)} …</code></div></div>
    <div class="mut" style="font-size:12px;margin-top:8px">仅命令级临时指定，用完即清；不写全局环境变量、不改系统代理。</div>`;
}
function openSubDialog(name, url) {
  UI_subEdit = name || '';
  modal(name ? '编辑订阅' : '添加订阅',
    `<div class="mut" style="margin-bottom:10px;font-size:12px">支持 Clash/clash.meta YAML、base64 / share-link 订阅、机场订阅链接（自动读取流量与到期）；<code>file:sub.yaml</code> 指程序目录下的本地文件。</div>
     <div class="row" style="align-items:stretch;flex-direction:column"><input class="input w" id="sub-name" placeholder="名称（留空按文件名）" value="${esc(name || '')}"><input class="input w" id="sub-url" placeholder="https://… 或 file:xxx.yaml" value="${esc(url || '')}"></div>`,
    '<button class="btn" data-act="modal-close">取消</button><button class="btn primary" data-act="subadd">' + (name ? '保存并拉取' : '添加并拉取') + '</button>');
  setTimeout(() => { const u = $('#sub-url'); if (u) { u.focus(); u.addEventListener('keydown', e => { if (e.key === 'Enter') document.querySelector('[data-act="subadd"]').click(); }); } }, 50);
}

/* ---------------------------------------------------------------- TUN 提权（弹 UAC） */
async function tunElevateFlow() {
  if (!confirm('TUN 模式需要管理员权限。\n\n点「确定」会弹出 UAC 授权窗口，确认后程序将以管理员身份重启控制台与内核（约 3~10 秒，期间代理短暂中断）。\n点「取消」则保持现状。')) return;
  const e = await api('/api/tun-elevate', {});
  if (!e.ok) { toast('提权失败：' + (e.error || '未知错误'), 'bad'); return; }
  toast('已弹出 UAC 授权窗口，请点「是」…', 'warn');
  for (let i = 0; i < 40; i++) {
    await new Promise(res => setTimeout(res, 1000));
    try { const st = await api('/api/status'); if (st && st.admin) { toast('已以管理员身份运行，TUN 模式生效', 'ok'); setTimeout(() => location.reload(), 800); return; } } catch (err) { /* 控制台重启中 */ }
  }
  toast('等待管理员实例接管超时，请手动重新打开程序', 'bad');
}

/* ---------------------------------------------------------------- 窗口控制（最小化到托盘 / 关闭选择） */
async function winAct(action) {
  const r = await api('/api/window', { action });
  if (action === 'minimize') {
    if (r && r.ok) toast('已最小化到托盘 · 代理继续运行，点托盘图标恢复窗口', 'ok');
    else toast('最小化失败：' + ((r && r.error) || '未找到控制台窗口'), 'bad');
  }
  // close_console / quit_all：后端先回包再退出，窗口随之关闭，这里无需后续动作
}
function closeWindowFlow() {
  const mode = ((UI.status || {}).settings || {}).close_action || 'ask';
  if (mode === 'tray') return winAct('minimize');
  if (mode === 'quit_console' || mode === 'quit_all') return winAct(mode);
  const body = `<div class="mut" style="font-size:12.5px;margin-bottom:10px">请选择关闭 aiproxy 控制台窗口的方式（可在「设置 → 窗口与缓存 → 关闭按钮行为」里固定为某一项，不再询问）：</div>
    <div class="close-opts">
      <button class="close-opt" data-act="win-do" data-do="minimize"><b>— 最小化到托盘</b><span>窗口收起，控制台与代理继续运行；点托盘图标或再双击启动器恢复窗口</span></button>
      <button class="close-opt" data-act="win-do" data-do="close_console"><b>✕ 退出控制台（代理继续运行）</b><span>关闭界面与后台控制进程，内核照常跑，已开启的系统代理不断流</span></button>
      <button class="close-opt danger" data-act="win-do" data-do="quit_all"><b>⏻ 退出并停止代理</b><span>关闭系统代理、停止内核并退出托盘图标，电脑恢复到无代理状态</span></button>
    </div>`;
  modal('关闭 aiproxy 控制台', body, '<button class="btn" data-act="modal-close">取消</button>', true);
}

/* ---------------------------------------------------------------- 事件 */
document.addEventListener('click', async e => {
  const el = e.target.closest('[data-act]');
  if (!el) {                                    // 「点击复制」的 code.copy 没有 data-act，单独接住
    const cp = e.target.closest('.copy[data-copy]');
    if (cp) UI.copy(cp.dataset.copy, cp);
    return;
  }
  const act = el.dataset.act, d = el.dataset; const s = UI.status || {};
  if (act === 'nav') { e.preventDefault(); nav(d.page); return; }
  if (act === 'modal-close') { UI.closeModal(); return; }
  if (act === 'win-min') { await winAct('minimize'); return; }
  if (act === 'win-close') { closeWindowFlow(); return; }
  if (act === 'win-do') { UI.closeModal(); await winAct(d.do); return; }
  if (act === 'cache-auto') {
    const r = await api('/api/settings', { cache_auto_clean: d.on === '1' });
    if (r.error) { toast('保存失败：' + r.error, 'bad'); return; }
    toast(d.on === '1' ? '已开启：每次启动控制台自动清理浏览器缓存' : '已关闭启动自动清理', 'ok');
    await tick(); renderSettings(true); return;
  }
  if (act === 'cache-clean') {
    el.disabled = true; el.textContent = '清理中…';
    const r = await api('/api/cache-clean', {});
    el.disabled = false; el.textContent = '立即清理';
    if (r.error) toast('清理失败：' + r.error, 'bad');
    else toast(r.freed > 0 ? ('已清理缓存，释放 ' + fmtB(r.freed) + '（清理前 ' + fmtB(r.before) + '）') : '没有可释放的缓存（可能窗口正在运行占用文件，退出窗口后再清）', r.freed > 0 ? 'ok' : 'warn');
    return;
  }
  if (act === 'group-toggle') { UI.closed[d.name] = !UI.closed[d.name]; const g = el.closest('.group'); if (g) g.classList.toggle('closed', !!UI.closed[d.name]); return; }
  if (act === 'tg-add') { openTargetDialog(d.group); return; }
  if (act === 'tg-save') {
    const name = ($('#tg-name').value || '').trim(); const url = ($('#tg-url').value || '').trim();
    if (!name || !url) { toast('名称和 URL 都要填', 'warn'); return; }
    const r = await api('/api/targets', { action: 'add', group: UI_tgGroup, name, url, core: $('#tg-core').checked });
    if (r.ok === false) { toast('添加失败：' + (r.error || ''), 'bad'); return; }
    UI.closeModal(); toast('已添加目标 ' + name, 'ok');
    UI_targets = null; await loadTargets(); if (UI.page === 'home') renderHome(); return;
  }
  if (act === 'tg-del') {
    if (!confirm('删除验证目标「' + d.name + '」？')) return;
    const r = await api('/api/targets', { action: 'del', group: d.group, name: d.name });
    if (r.ok === false) { toast('删除失败：' + (r.error || ''), 'bad'); return; }
    toast('已删除 ' + d.name, 'ok');
    UI_targets = null; await loadTargets(); if (UI.page === 'home') renderHome(); return;
  }
  if (act === 'tg-core') {
    const r = await api('/api/targets', { action: 'core', group: d.group, name: d.name });
    if (r.ok === false) { toast('切换失败：' + (r.error || ''), 'bad'); return; }
    const hit = (r.targets || []).filter(t => t.name === d.name)[0];
    toast(hit && hit.core ? d.name + ' 已参与判定' : d.name + ' 已设为不判定', 'ok');
    UI_targets = null; await loadTargets();      // 后端返回 {ok,targets}，要重新 GET 完整 {ai,global}
    if (UI.page === 'home') renderHome(); return;
  }
  if (act === 'tg-retest') {
    el.disabled = true; el.textContent = '测中…';
    const r = await api('/api/verify?only=' + encodeURIComponent(d.name) + (d.group === 'global' ? '&global=1' : ''));
    el.disabled = false; el.textContent = '重测';
    if (r.error) { toast('重测失败：' + r.error, 'bad'); return; }
    toast(d.name + '：' + (r.results && r.results[d.name] ? r.results[d.name][0] : '无回包'), 'ok');
    await tick(); return;
  }
  if (act === 'copy') { UI.copy(d.copy, el); return; }
  if (act === 'env-retry') { UI.env = null; UI._envErr = ''; loadEnv(true); return; }
  if (act === 'set-env-retry') { UI.env = null; renderEnvTable($('#set-env')); return; }
  if (act === 'custom-toggle') { UI.customOpen = !UI.customOpen; renderCustom(); return; }
  if (act === 'core') { runJob(d.on === '1' ? 'start' : 'stop'); return; }
  if (['start', 'stop', 'restart', 'test', 'check', 'checkfull', 'reload', 'subupdate', 'verify', 'verify-global', 'clearbad', 'delayall'].includes(act)) {
    if (act === 'geo-refresh') { el.disabled = true; const old = el.textContent; el.textContent = '查询中…'; let r; try { r = await api('/api/geo'); } catch (e) { r = { ok: false, error: e && e.message ? e.message : String(e) }; } el.disabled = false; el.textContent = old; if (!r || r.error || r.ok === false) { toast('IP 查询失败：' + ((r && r.error) || '各数据源均无响应'), 'bad'); return; } toast('IP 信息已更新（' + ((r.geo_info && r.geo_info.source) || '出口归属') + '）', 'ok'); await tick(); return; }
    if (act === 'verify') { el.disabled = true; const r = await api('/api/verify'); el.disabled = false; if (r.error || r.ok === false) toast('验证失败：' + (r.error || '未运行'), 'bad'); else { toast('验证完成', 'ok'); await tick(); } return; }
    if (act === 'verify-global') { el.disabled = true; const r = await api('/api/verify?global=1'); el.disabled = false; if (r.error || r.ok === false) toast('外网验证失败：' + (r.error || '未运行'), 'bad'); else { toast('外网验证完成：' + (r.ok ? '可用' : '不可用'), r.ok ? 'ok' : 'bad'); await tick(); } return; }
    if (act === 'clearbad') { await api('/api/clearbad', {}); toast('黑名单已清除', 'ok'); await tick(); return; }
    if (act === 'checkfull') { runJob('check', { full: true }); return; }
    runJob(act); return;
  }
  if (act === 'speed') { el.disabled = true; el.textContent = '测速中…'; const r = await api('/api/speed', {}); el.disabled = false; el.textContent = '测速'; toast(r.ok ? '当前节点吞吐 ' + r.kbps + ' KB/s（' + fmtB(r.bytes) + ' / ' + Math.round(r.ms) + ' ms）' : '测速失败：当前节点不可用', r.ok ? 'ok' : 'bad'); return; }
  if (act === 'mode') { const r = await api('/api/mode', { mode: d.mode }); if (r.error) toast('切换失败：' + r.error, 'bad'); else { toast('已切换：' + ({ rule: '规则模式（国内直连）', global: '全局模式', direct: '直连模式' }[d.mode]), 'ok'); await tick(); } return; }
  if (act === 'sysproxy') { const r = await api('/api/sysproxy', { on: d.on === '1' }); toast(r.ok ? (d.on === '1' ? '系统代理已开启 → 127.0.0.1:' + s.port + '（规则模式国内仍直连）' : '系统代理已关闭') : '操作失败：' + JSON.stringify(r.sysproxy || {}), r.ok ? 'ok' : 'bad'); await tick(); return; }
  if (act === 'autostart') { const r = await api('/api/autostart', { on: d.on === '1' }); toast(r.msg || (r.ok ? '已更新' : '失败'), r.ok ? 'ok' : 'bad'); await tick(); return; }
  if (act === 'breaker') { const r = await api('/api/settings', { breaker: d.on === '1' }); await tick(); toast(r && r.ok ? (d.on === '1' ? '熔断已开启' : '熔断已关闭') : '保存失败：' + ((r && r.error) || '未知'), r && r.ok ? 'ok' : 'bad'); return; }
  if (act === 'select') {
    const name = d.name, group = d.group || ''; if (!s.running) { toast('内核未运行', 'warn'); return; }
    if (name === 'DIRECT' && !group) { if (!confirm('DIRECT = AI 域名也直连（国内打不开）。确定？')) return; }
    const body = { name }; if (group) body.group = group;
    const r = await api('/api/select', body);
    if (r.ok === false) { toast('选用失败：' + JSON.stringify(r.error), 'bad'); return; }
    const gpre = group === 'PROXY' ? '外网组 ' : '';
    const autoSel = ['AUTO', 'PROXY-AUTO'].includes(name);
    toast(gpre + (autoSel ? '已切回自动选择' : '已选用 ' + name + '（已固定）' + (name === 'FALLBACK' || name === 'DIRECT' ? '' : '，建议点「智能优选」复核')), 'ok');
    UI.groups = []; UI.nodes = []; await loadNodes(); if (UI.page === 'proxies') renderGroups(); await tick(); return;
  }
  if (act === 'subtoggle') { runJob('subtoggle', { name: d.name, enabled: d.on === '1' }); return; }
  if (act === 'subupdate-one') { runJob('subupdate', { name: d.name }, '更新「' + d.name + '」'); return; }
  if (act === 'subadd-open') { openSubDialog(d.name && d.url ? d.name : '', d.url || ''); return; }
  if (act === 'subadd') { const url = ($('#sub-url').value || '').trim(); if (!url) { toast('请填订阅链接', 'warn'); return; } const nm = ($('#sub-name').value || '').trim(); UI.closeModal(); runJob('subadd', { url, name: nm || undefined, orig: UI_subEdit || undefined }); return; }
  if (act === 'subrm') { if (!confirm('删除订阅「' + d.name + '」？缓存的节点文件也会删掉。')) return; runJob('subrm', { name: d.name }); return; }
  if (act === 'repoadd') { runJob('repoadd', { file: d.file }); return; }
  if (act === 'customadd-open') { openCustomDialog(); return; }
  if (act === 'customadd') {
    const links = ($('#custom-links') || {}).value || '';
    if (!links.trim()) { toast('请粘贴分享链接', 'warn'); return; }
    const r = await api('/api/customadd', { link: links, name: (($('#custom-name') || {}).value || '').trim() });
    if (r.error || r.ok === false) { toast('添加失败：' + (r.error || ''), 'bad'); return; }
    UI.closeModal();
    toast('解析添加中，完成后自动重载…', 'ok');
    if (r.job) { UI.curJob = r.job; UI.lastJob = r.job; updateBanner(); }
    renderCustom();
    return;
  }
  if (act === 'customrm') { if (!confirm('删除自建节点「' + d.name + '」？')) return; await api('/api/customrm', { index: Number(d.index) }); toast('已删除，重载中…', 'ok'); renderCustom(); await tick(); return; }
  if (act === 'customclean') {
    if (!confirm('删除所有当前延迟测速未通过（死）的自建节点？内核没在跑或未加载的不会动。')) return;
    const b = $('#act') || document.querySelector('[data-act="customclean"]');
    if (b) { b.disabled = true; }
    try {
      const r = await api('/api/customclean', {});
      if (r.started) { toast('清理已开始，内核重载中…', 'ok'); UI.customOpen = true; setTimeout(() => { renderCustom(); }, 2500); }
      else toast('没有可清理的（内核未在跑）', 'warn');
    } catch (e) { toast('清理失败：' + e.message, 'err'); }
    finally { if (b) b.disabled = false; }
    return;
  }
  if (act === 'manifest-refresh') { const box = $('#repo-card'); if (box) box.innerHTML = '<div class="card"><div class="empty">刷新中…</div></div>'; const r = await api('/api/manifest?force=1'); UI.manifest = r; loadManifest(); return; }
  if (act === 'connclose') { UI.closed[d.id] = 1; await api('/api/connections?id=' + encodeURIComponent(d.id), undefined, 'DELETE'); renderConnRows(); return; }
  if (act === 'connall') { await api('/api/connections', undefined, 'DELETE'); UI.conns = null; await loadConns(); renderConnRows(); toast('已断开全部连接', 'ok'); return; }
  if (act === 'rules-edit') { openRulesEditor(d.file); return; }
  if (act === 'rules-save') { const ta = $('#rules-text'); const text = ta.value; const file = ta.dataset.file || ''; const r = await api('/api/rules-file', file ? { text, file } : { text }); if (r.error || r.ok === false) { toast('保存失败：' + (r.error || ''), 'bad'); return; } UI.closeModal(); toast('规则已保存，重载中…', 'ok'); if (r.job) { UI.curJob = r.job; UI.lastJob = r.job; updateBanner(); } UI.rules = null; if (UI.page === 'rules') renderRules(); return; }
  if (act === 'logs-source') {
    UI.logSource = UI.logSource === 'error' ? 'core' : 'error';
    UI.logLines = [];
    if (UI.logSse) { UI.logSse.close(); UI.logSse = null; }
    if (UI.logTimer) { clearInterval(UI.logTimer); UI.logTimer = null; }
    renderTopbar(); renderLogs(false);
    return;
  }
  if (act === 'logs-level') { UI.logLevel = d.level; prefSet('logLevel', d.level); renderTopbar(); renderLogView(); if (UI.logSse) { UI.logSse.close(); UI.logSse = null; } manageStreams(); return; }
  if (act === 'logs-pause') {
    UI.logPaused = !UI.logPaused;
    if (UI.logPaused && UI.logSse) { UI.logSse.close(); UI.logSse = null; }
    renderTopbar(); updateLogCount();
    if (!UI.logPaused) manageStreams();
    toast(UI.logPaused ? '已暂停接收（已有内容保留）' : '已恢复接收日志', 'ok');
    return;
  }
  if (act === 'logs-clear') { UI.logLines = []; renderLogView(); updateLogCount(0); return; }
  if (act === 'conn-sort') { UI.connSort = d.val; prefSet('connSort', d.val); $$('#conn-sort button').forEach(b => b.classList.toggle('active', b.dataset.val === d.val)); renderConnRows(); return; }
  if (act === 'net-retry') {
    el.disabled = true; el.textContent = '重试中…';
    await tick();
    if (UI.offline) { el.disabled = false; el.textContent = '重试连接'; toast('仍连不上控制台，请确认 aiproxy 正在运行', 'bad'); }
    return;
  }
  if (act === 'open-dir') { api('/api/open', { what: d.what || 'root' }); return; }
  if (act === 'set-seg') { const seg = el.parentElement; $$('.active', seg).forEach(b => b.classList.remove('active')); el.classList.add('active'); return; }
  if (act === 'set-type') { el.classList.toggle('primary'); return; }
  if (act === 'set-region') { el.classList.toggle('primary'); return; }
  // AI 出口地区锁是单选：点谁谁亮，其余灭（'' = 不锁）
  if (act === 'set-lock') { $$('#set-lock .primary').forEach(b => b.classList.remove('primary')); el.classList.add('primary'); return; }
  if (act === 'settings-save') {
    const ex = $$('#set-types .primary').map(b => b.dataset.val), rg = $$('#set-regions .primary').map(b => b.dataset.val);
    const logLevel = (($('#set-loglevel .active') || {}).dataset || {}).val, theme = (($('#set-theme .active') || {}).dataset || {}).val;
    const finalVal = (($('#set-final .active') || {}).dataset || {}).val || 'DIRECT';
    const tunStack = (($('#set-tunstack .active') || {}).dataset || {}).val || 'system';
    const winRaw = ($('#set-window') || {}).value || '';
    const winOk = /^\d{3,4}\s*[,，]\s*\d{3,4}$/.test(winRaw.trim());
    const body = { port: +$('#set-port').value, api_port: +$('#set-api').value, web_port: +$('#set-web').value, test_url: $('#set-testurl').value.trim(), watch_interval: Math.max(60, +$('#set-watch').value || 300), log_level: logLevel, theme, exclude_types: ex, exclude_regions: rg, final: finalVal, tun_stack: tunStack, close_action: ((UI.status || {}).settings || {}).close_action || 'ask' };
    // AI 出口地区锁：元素在设置页时一并提交（'' = 不锁）
    const lockEl = $('#set-lock .primary');
    if (lockEl) body.ai_region_lock = lockEl.dataset.val || '';
    const gpEl = $('#set-gprefer');
    if (gpEl) body.global_region_prefer = gpEl.value.split(/[,，\s]+/).map(x => x.trim().toUpperCase()).filter(Boolean);
    if (winOk) body.window_size = winRaw.trim().replace('，', ',');
    else if (winRaw.trim()) toast('窗口尺寸格式应为 宽,高（如 960,640）', 'warn');
    // TUN：只传显式切换的开关（tun-toggle 动作单独处理，此处不重复传 tun_enabled，避免误关）
    // DNS 已搬到首页「快速开关」里的独立保存按钮；这里只有输入框存在时才带上，避免「保存设置」把自定义 DNS 清空
    const dnsEl = $('#set-dns');
    if (dnsEl) {
      const dnsRe = /^(\d+\.){3}\d+$|^\[[0-9a-fA-F:.]+\]$|^(https?|tls|quic|h3|dhcp):\/\/\S+$/i;
      const dnsAll = dnsEl.value.split(/[,，\n]/).map(x => x.trim()).filter(Boolean);
      const dnsList = dnsAll.filter(x => dnsRe.test(x));
      const dnsBad = dnsAll.filter(x => !dnsRe.test(x));
      body.dns_nameserver = dnsList;
      if (dnsBad.length) toast('已忽略 ' + dnsBad.length + ' 条无法识别的 DNS：' + dnsBad.slice(0, 3).join('、'), 'warn');
    }
    if (dnsBad.length) toast('已忽略 ' + dnsBad.length + ' 条无法识别的 DNS：' + dnsBad.slice(0, 3).join('、'), 'warn');
    const r = await api('/api/settings', body);
    if (r.error) { toast('保存失败：' + r.error, 'bad'); return; }
    UI.env = null; UI.homeSig = '';
    if (r.restart_needed) { toast('已保存，重启内核生效…'); runJob('restart'); } else toast('已保存', 'ok');
    await tick(); return;
  }
  if (act === 'tun-toggle') {
    const on = d.on === '1';
    const r = await api('/api/settings', { tun_enabled: on });
    if (r.need_admin) { await tunElevateFlow(); return; }
    if (r.error) { toast('TUN 开启失败：' + r.error, 'bad'); return; }
    const bad = (r.changed || []).find(x => x.indexOf('_tun_live_failed') === 0);
    if (!r.restart_needed && !bad) toast(on ? 'TUN 模式已开启 · 全部应用现在就走代理' : 'TUN 模式已关闭 · 国内与游戏恢复直连', on ? 'ok' : 'warn');
    else toast(bad ? ('TUN 已保存，热切换未生效：' + bad.slice(18) + '（重启内核后生效）') : (on ? 'TUN 已保存，重启内核生效' : 'TUN 已保存，重启内核后关闭'), bad ? 'bad' : 'ok');
    UI.homeSig = '';
    await tick(); return;
  }
  if (act === 'tun-elevate') { await tunElevateFlow(); return; }
  if (act === 'dns-check') {
    el.disabled = true; const oldTxt = el.textContent; el.textContent = '检测中…';
    try { UI.dnsCheck = await api('/api/dns-check'); UI.dnsCheckStamp = Date.now(); }
    catch (err) { toast('DNS 检测失败：' + ((err && err.message) || err), 'bad'); }
    el.disabled = false; el.textContent = oldTxt;
    UI.homeSig = '';
    const items = (UI.dnsCheck && UI.dnsCheck.items) || [];
    const ai = items.filter(x => x.tag === 'AI'); const fakeOk = ai.filter(x => x.fake).length;
    if (items.length) toast('DNS 检测完成：AI 域名假 IP ' + fakeOk + '/' + ai.length + '，其余 ' + items.filter(x => x.ok && !x.fake).length + ' 个真实解析', (ai.length && fakeOk === ai.length) ? 'ok' : 'warn');
    await tick(); return;
  }
  if (act === 'dns-save') {
    // 首页「自定义 DNS」：解析规则与设置页一致，支持 IP / [IPv6] / DoH / DoT / quic / dhcp
    const raw = ($('#home-dns') || {}).value || '';
    const re = /^(\d+\.){3}\d+$|^\[[0-9a-fA-F:.]+\]$|^(https?|tls|quic|h3|dhcp):\/\/\S+$/i;
    const all = raw.split(/[,，\n]/).map(x => x.trim()).filter(Boolean);
    const list = all.filter(x => re.test(x));
    const bad = all.filter(x => !re.test(x));
    el.disabled = true;
    const r = await api('/api/settings', { dns_nameserver: list });
    el.disabled = false;
    if (r.error) { toast('DNS 保存失败：' + r.error, 'bad'); return; }
    if (bad.length) toast('已忽略 ' + bad.length + ' 条无法识别的 DNS：' + bad.slice(0, 3).join('、'), 'warn');
    UI.homeSig = '';
    if (r.restart_needed) { toast('DNS 已保存，正在重启内核…', 'ok'); runJob('restart'); }
    else toast(list.length ? 'DNS 已保存' : '已恢复内核默认 DNS', 'ok');
    await tick(); return;
  }
  if (act === 'dns-fakeip') {
    const r = await api('/api/settings', { dns_fake_ip: d.on === '1' });
    if (r.error) { toast('fake-ip 设置失败：' + r.error, 'bad'); return; }
    UI.homeSig = '';
    if (r.restart_needed) { toast('DNS 设置已保存，正在重启内核…', 'ok'); runJob('restart'); }
    else toast('DNS 设置已保存', 'ok');
    await tick(); return;
  }
  if (act === 'rule-toggle') {
    const body = {}; body.rule_sets = { ai: !!(s.settings && s.settings.rule_sets && s.settings.rule_sets.ai), global: !!(s.settings && s.settings.rule_sets && s.settings.rule_sets.global), reject: !!(s.settings && s.settings.rule_sets && s.settings.rule_sets.reject) };
    body.rule_sets[d.key] = d.on === '1';
    const r = await api('/api/settings', body);
    if (r.error) toast('开关失败：' + r.error, 'bad'); else { toast('规则已更新并热重载', 'ok'); await tick(); renderSettings(true); }
    return;
  }
  if (act === 'update-check') { el.disabled = true; el.textContent = '检查中…'; const r = await api('/api/version?force=1'); el.disabled = false; el.textContent = '检查更新'; if (r.error) toast('检查失败：' + r.error, 'bad'); else { const u = updateInfo(r); toast(u.hasNew ? '发现新版 ' + u.ver : '已是最新 ' + (r.app_version || ''), u.hasNew ? 'ok' : 'warn'); await tick(); } return; }
  if (act === 'update-apply') {
    if (!confirm('将下载并应用最新版，覆盖当前程序文件（旧版自动备份到程序目录 run\\backup）。完成后自动重启控制台，内核会重启。确定？')) return;
    runJob('update', { apply: true });
    return;
  }
  if (act === 'pack') { runJob('pack'); return; }
  if (act === 'restart-console') {
    const r = await api('/api/restart-console', {});
    if (r && r.started) { toast('控制台正在重启（内核不断），稍后自动刷新页面…', 'ok'); setTimeout(() => location.reload(), 4500); }
    else toast('重启失败：' + ((r && (r.error || (r.busy ? '另一个操作正在进行：' + (OPNAME[r.busy] || r.busy) : ''))) || '未知'), 'bad');
    return;
  }
});

/* ---------------------------------------------------------------- 启动 */
const PAGE_ORDER = ['home', 'proxies', 'profiles', 'connections', 'rules', 'logs', 'tests', 'settings'];
async function init() {
  $$('.nav-item').forEach(a => a.addEventListener('click', () => nav(a.dataset.page)));
  window.addEventListener('hashchange', () => nav(location.hash.slice(1)));
  $('#modal-mask').addEventListener('click', e => { if (e.target === $('#modal-mask')) UI.closeModal(); });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') { UI.closeModal(); return; }
    if (e.altKey && !e.ctrlKey && !e.metaKey && /^[1-8]$/.test(e.key)) { e.preventDefault(); nav(PAGE_ORDER[+e.key - 1]); }
  });
  window.addEventListener('resize', () => { if (UI.page === 'home') drawChart(); });
  await tick();
  nav(location.hash.slice(1) || 'home');
  setInterval(tick, 2500);
  setInterval(() => { if (UI.page === 'connections') { loadConns().then(() => renderConnRows()).catch(() => { }); } if (UI.page === 'home' && UI.status && !UI.status.running) { const dn = $('#rate-down'); if (dn) dn.textContent = '0 B/s'; } }, 2000);
}
init();
