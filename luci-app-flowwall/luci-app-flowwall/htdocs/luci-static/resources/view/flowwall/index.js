'use strict';
'require view';
'require rpc';
'require ui';
'require fs';
'require poll';
'require view.flowwall.icons as fwIcons';

var appIcon = fwIcons.appIcon;
var renderPieCard = fwIcons.renderPieCard;
var renderDualDonutCard = fwIcons.renderDualDonutCard;

var callStatus = rpc.declare({ object: 'luci.flowwall', method: 'status', expect: {} });
// Keep raw app records cleanly reconciled with sampled totals; WAN exit total is shown separately as reference.
function withWanGap(apps, report) {
	return apps;
}

function basis(report) {
	if (!report) return '应用采样 0 B';
	if (report.wan && report.wan.total > 0) {
		var cov = report.wan_coverage_pct != null ? (' · WAN覆盖 ' + Number(report.wan_coverage_pct).toFixed(1) + '%') : '';
		return '采样 ' + fmtBytes(report.total_bytes || 0) + ' / WAN ' + fmtBytes(report.wan.total) + cov;
	}
	return '应用采样 ' + fmtBytes(report.total_bytes || 0);
}

function wanSize(value) {
	var unit = 0;
	while (value >= 1024 && unit < 4) { value /= 1024; unit++; }
	return value.toFixed(unit ? 1 : 0) + ' ' + ['B','KB','MB','GB','TB'][unit];
}
var callLive = rpc.declare({ object: 'luci.flowwall', method: 'live', expect: {} });
var callAppCatalog = rpc.declare({ object: 'luci.flowwall', method: 'app_catalog', expect: {} });
var callCheckUpdate = rpc.declare({ object: 'luci.flowwall', method: 'check_update', expect: {} });
var callDoSelfUpdate = rpc.declare({ object: 'luci.flowwall', method: 'do_self_update', params: ['download_url', 'force'], expect: {} });
var callSetAutoUpdate = rpc.declare({ object: 'luci.flowwall', method: 'set_auto_update', params: ['enabled', 'hour'], expect: {} });
var callListApps = rpc.declare({ object: 'luci.flowwall', method: 'list_apps', expect: {} });
var callGetLogs = rpc.declare({ object: 'luci.flowwall', method: 'get_logs', expect: {} });
var callSecurityLogs = rpc.declare({ object: 'luci.flowwall', method: 'security_logs', params: ['days'], expect: {} });
var callNftPreview = rpc.declare({ object: 'luci.flowwall', method: 'nft_preview', expect: {} });
var callSaveCfg = rpc.declare({
	object: 'luci.flowwall',
	method: 'save_config',
	params: [
		'strict_no_domain', 'bt_correlate', 'perf_profile', 'online_update_enabled', 'online_schedule',
		'online_update_hour', 'auto_learn_enabled', 'auto_learn_interval_min', 'keep_snapshots',
		'upload_rate_kb', 'download_rate_kb', 'video_rate_kb', 'chat_rate_kb', 'call_min_rate_kb', 'bt_min_bytes_kb'
	],
	expect: {}
});
var callSaveUserRules = rpc.declare({ object: 'luci.flowwall', method: 'save_user_rules', params: ['aliases', 'domains'], expect: {} });
var callLookupAppSigs = rpc.declare({ object: 'luci.flowwall', method: 'lookup_app_sigs', params: ['query'], expect: {} });
var callGetAiCfg = rpc.declare({ object: 'luci.flowwall', method: 'get_ai_config', expect: {} });
var callSaveAiCfg = rpc.declare({
	object: 'luci.flowwall',
	method: 'save_ai_config',
	params: ['enabled', 'api_url', 'model', 'api_key', 'run_hour', 'max_domains_per_run'],
	expect: {}
});
var callRunAiLearn = rpc.declare({ object: 'luci.flowwall', method: 'run_ai_learn', expect: {} });
var callUpsertApp = rpc.declare({
	object: 'luci.flowwall',
	method: 'upsert_app',
	params: ['app_id', 'name', 'category_id', 'category_name', 'signatures_text', 'replace'],
	expect: {}
});
var callDeleteApp = rpc.declare({ object: 'luci.flowwall', method: 'delete_app', params: ['app_id'], expect: {} });
var callRollback = rpc.declare({ object: 'luci.flowwall', method: 'rollback_sigs', params: ['snap'], expect: {} });
var callLearnNow = rpc.declare({ object: 'luci.flowwall', method: 'learn_now', expect: {} });
var callUpdateOnline = rpc.declare({ object: 'luci.flowwall', method: 'update_online', expect: {} });
var callSyncUserAssets = rpc.declare({ object: 'luci.flowwall', method: 'sync_user_assets', expect: {} });
var callLearnPcap = rpc.declare({ object: 'luci.flowwall', method: 'learn_pcap', params: ['app_id', 'name', 'category_id'], expect: {} });
var callToggleBlockApp = rpc.declare({ object: 'luci.flowwall', method: 'toggle_block_app', params: ['app', 'src_ip', 'block'], expect: {} });
var callSavePolicies = rpc.declare({ object: 'luci.flowwall', method: 'save_policies', params: ['enabled', 'app_policies', 'whitelist_ips'], expect: {} });
var callBanIp = rpc.declare({ object: 'luci.flowwall', method: 'ban_ip', params: ['ip', 'reason'], expect: {} });
var callUnbanIp = rpc.declare({ object: 'luci.flowwall', method: 'unban_ip', params: ['ip'], expect: {} });
var callUnbanAutoIp = rpc.declare({ object: 'luci.flowwall', method: 'unban_auto_ip', params: ['ip'], expect: {} });
var callSaveDeviceOverride = rpc.declare({
	object: 'luci.flowwall',
	method: 'save_device_override',
	params: ['key', 'ip', 'alias', 'device_type', 'limit_mbps'],
	expect: {}
});
var callClassifyUnknown = rpc.declare({
	object: 'luci.flowwall',
	method: 'classify_unknown',
	params: ['dst_ip', 'host', 'app_name', 'category_name'],
	expect: {}
});
var callSaveSecCfg = rpc.declare({
	object: 'luci.flowwall',
	method: 'save_security_config',
	params: [
		'native_enabled', 'threat_intel_enabled', 'threat_feeds',
		'honeypot_enabled', 'honeypot_ports', 'ssh_guard_enabled',
		'ssh_max_fails', 'scan_guard_enabled', 'scan_rate_per_sec', 'auto_ban_hours'
	],
	expect: {}
});
var callUpdateThreatFeeds = rpc.declare({ object: 'luci.flowwall', method: 'update_threat_feeds', expect: {} });

function fmtBytes(b) {
	b = Number(b || 0);
	if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
	if (b >= 1048576) return (b / 1048576).toFixed(2) + ' MB';
	if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
	return b + ' B';
}

function fmtDur(sec) {
	sec = Math.max(0, Math.round(Number(sec || 0)));
	var h = Math.floor(sec / 3600);
	var m = Math.floor((sec % 3600) / 60);
	var s = sec % 60;
	if (h > 0) return h + '小时' + (m > 0 ? m + '分' : '');
	if (m > 0) return m + '分' + (s > 0 ? s + '秒' : '');
	return s + '秒';
}

function fmtDateTime(ts) {
	if (!ts) return '尚未执行';
	return new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false });
}

function fmtStamp(ts) {
	if (!ts) return '-';
	var d = new Date(ts * 1000);
	var pad = function(n) { return (n < 10 ? '0' : '') + n; };
	return pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
}

var ACT_COLORS = {
	'语音/视频通话': '#10b981',
	'AI对话/请求': '#6366f1',
	'即时聊天': '#06b6d4',
	'即时聊天/媒体': '#0891b2',
	'发送文件/媒体': '#a855f7',
	'接收文件/媒体': '#2563eb',
	'上传/传文件': '#8b5cf6',
	'上传/做种': '#7c3aed',
	'DHT/信令': '#0d9488',
	'视频/直播': '#f59e0b',
	'音乐/音频': '#ec4899',
	'下载': '#3b82f6',
	'保活/心跳': '#94a3b8',
	'网页/API': '#64748b',
	'未识别': '#ef4444'
};

var LAYER_META = [
	['payload_ac', 'AC 自动机字节特征', '#2563eb'],
	['payload_regex', '正则字节特征', '#9333ea'],
	['tls_ja3', 'TLS JA3/JA4 / 证书 / ALPN 指纹', '#6366f1'],
	['http_ua', 'HTTP 头部 / UA 特征', '#0891b2'],
	['l7_proto', '七层协议指纹 (nDPI/L7)', '#10b981'],
	['flow_profile', '流量形态与包长特征', '#8b5cf6'],
	['peer_p2p', '对端关联图 (P2P/RTC/同簇)', '#7c3aed'],
	['ip_cidr', '专属服务端 IP / 网段', '#0d9488'],
	['port', '特定服务端口', '#06b6d4'],
	['domain_opt', '可选域名辅助', '#f59e0b'],
	['unknown', '未识别', '#ef4444']
];

var CATEGORIES = [
	'即时通讯', 'AI与大模型', '视频与短剧', 'P2P与下载', '游戏与平台',
	'办公与协作', '电商与生活', '云服务与基础设施', '自建与内网服务', '安全与隧道', '系统与网络'
];

function _rgbLum(str) {
	if (!str) return null;
	var m = str.match(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([\d.]+))?/);
	if (!m) return null;
	var alpha = m[4] !== undefined ? parseFloat(m[4]) : 1;
	if (alpha <= 0.15) return null;
	return 0.299 * parseInt(m[1], 10) + 0.587 * parseInt(m[2], 10) + 0.114 * parseInt(m[3], 10);
}

function detectDarkMode() {
	try {
		var html = document.documentElement;
		var body = document.body;
		var hAttr = (html.getAttribute('data-darkmode') || '') + ' ' + (html.getAttribute('data-theme') || '') + ' ' + (html.className || '');
		var bAttr = body ? ((body.getAttribute('data-darkmode') || '') + ' ' + (body.getAttribute('data-theme') || '') + ' ' + (body.className || '')) : '';
		if (/\b(dark|dark-mode|true)\b/i.test(hAttr) || /\b(dark|dark-mode)\b/i.test(bAttr)) return true;

		/* 1. Check computed text color of body / maincontent: light text (lum > 145) is ALWAYS a dark theme */
		var textTargets = [document.querySelector('#maincontent'), document.querySelector('.main-right'), body, html];
		for (var t = 0; t < textTargets.length; t++) {
			if (!textTargets[t]) continue;
			var fgLum = _rgbLum(getComputedStyle(textTargets[t]).color);
			if (fgLum !== null && fgLum > 145) return true;
		}

		/* 2. Check computed background luminance across page containers */
		var bgTargets = [document.querySelector('#maincontent'), document.querySelector('.main-right'), document.querySelector('.main'), body, html];
		for (var i = 0; i < bgTargets.length; i++) {
			if (!bgTargets[i]) continue;
			var bgLum = _rgbLum(getComputedStyle(bgTargets[i]).backgroundColor);
			if (bgLum !== null) return bgLum < 140;
		}

		if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) return true;
	} catch (e) {}
	return false;
}

function ensureResponsiveCss() {
	if (document.getElementById('fw-responsive-css')) return;
	var css = [
		/* Follow the router's active LuCI theme natively (Vantage, Bootstrap Light/Dark, Argon, Material, FastNet, iStore) */
		'.fw-root { --fw-card:var(--card-bg-color, var(--background-color-high, var(--cbi-section-background, rgba(128,128,128,0.06)))); --fw-sub:var(--background-color-medium, rgba(128,128,128,0.09)); --fw-border:var(--border-color, var(--border-color-medium, rgba(128,128,128,0.22))); --fw-text:var(--text, var(--text-color-highest, var(--text-color-high, inherit))); --fw-text2:var(--text-2, var(--text-color-high, inherit)); --fw-muted:var(--text-3, var(--text-2, var(--text-color-medium, inherit))); --fw-pill:rgba(128,128,128,0.14); width:100%; max-width:1960px; margin:0 auto; box-sizing:border-box; color:var(--fw-text); }',
		'.fw-root [style*="background:#fff"], .fw-root [style*="background: #fff"], .fw-root .fw-kpi-card, .fw-root .fw-toolbar, .fw-root .fw-dual-card { background:var(--fw-card) !important; border-color:var(--fw-border) !important; color:var(--fw-text) !important; }',
		'.fw-root [style*="background:#f8fafc"], .fw-root [style*="background: #f8fafc"] { background:var(--fw-sub) !important; border-color:var(--fw-border) !important; color:var(--fw-text2) !important; }',
		'.fw-root [style*="background:#f1f5f9"] { background:var(--fw-pill) !important; color:var(--fw-text2) !important; }',
		'.fw-root [style*="background:#e2e8f0"] { background:var(--fw-border) !important; }',
		'.fw-root h2, .fw-root h3, .fw-root h4, .fw-root h5, .fw-root strong, .fw-root label, .fw-root summary { color:var(--fw-text) !important; }',
		'.fw-root [style*="color:#0f172a"], .fw-root [style*="color:#1e293b"], .fw-root [style*="color:#334155"] { color:var(--fw-text) !important; }',
		'.fw-root [style*="color:#475569"], .fw-root [style*="color:#64748b"], .fw-root [style*="color:#94a3b8"] { color:var(--fw-muted) !important; }',
		/* Tables inherit router theme text color with translucent theme-safe surfaces */
		'.fw-root table, .fw-root thead, .fw-root tbody, .fw-root tr, .fw-root td, .fw-root .table, .fw-root .tr, .fw-root .td { color:var(--fw-text) !important; background:transparent !important; border-color:var(--fw-border) !important; }',
		'.fw-root th, .fw-root .th, .fw-root tr.table-titles th { color:var(--fw-text) !important; background:var(--fw-sub) !important; border-color:var(--fw-border) !important; }',
		'.fw-root tr:hover td, .fw-root .tr:hover .td { background:rgba(128,128,128,0.12) !important; }',
		/* SVG donut text follows current theme text color automatically */
		'.fw-root svg text[fill="#0f172a"] { fill:currentColor !important; }',
		'.fw-root svg text[fill="#64748b"] { fill:currentColor !important; opacity:0.65; }',
		'.fw-root.fw-dark svg path[stroke="#ffffff"] { stroke:var(--bg, rgba(15,23,42,0.85)) !important; }',
		/* Body-mounted hover tooltip & modal dialogs also follow router theme */
		'.fw-tooltip { position:fixed; display:none; z-index:99999; background:var(--bg, var(--background-color-high, #fff)); color:var(--text, var(--text-color-highest, inherit)); border:1px solid var(--border-color, var(--border-color-medium, rgba(128,128,128,0.28))); border-radius:12px; box-shadow:0 12px 34px rgba(0,0,0,.28); padding:11px 16px 12px; min-width:236px; max-width:320px; font-size:12.5px; line-height:1.85; pointer-events:none; }',
		'.fw-tooltip-title { display:flex; align-items:center; gap:6px; font-weight:700; font-size:13px; margin-bottom:6px; padding-bottom:6px; border-bottom:1px solid var(--border-color, rgba(128,128,128,0.22)); }',
		'.fw-tooltip-k { color:var(--text-3, var(--text-color-medium, inherit)); opacity:0.75; flex:0 0 auto; }',
		'.fw-tooltip-v { font-variant-numeric:tabular-nums; overflow:hidden; text-overflow:ellipsis; }',
		/* Subtle translucent semantic tints that work cleanly on BOTH light and dark router themes */
		'.fw-root [style*="background:#fff1f2"] { background:rgba(225,29,72,.12) !important; border-color:rgba(225,29,72,.35) !important; }',
		'.fw-root [style*="background:#fffbeb"] { background:rgba(217,119,6,.12) !important; border-color:rgba(217,119,6,.35) !important; }',
		'.fw-root [style*="background:#faf5ff"] { background:rgba(147,51,234,.12) !important; border-color:rgba(147,51,234,.35) !important; }',
		'.fw-root [style*="background:#ecfdf5"] { background:rgba(5,150,105,.15) !important; border-color:rgba(5,150,105,.4) !important; }',
		'.fw-root [style*="background:#eef2ff"] { background:rgba(99,102,241,.18) !important; }',
		'.fw-root [style*="background:#f0fdf4"] { background:rgba(22,163,74,.14) !important; border-color:rgba(22,163,74,.35) !important; }',
		'.fw-root [style*="background:#fef2f2"] { background:rgba(220,38,38,.14) !important; border-color:rgba(220,38,38,.35) !important; }',
		'.fw-root.fw-dark [style*="background:#dcfce7"] { background:rgba(22,163,74,.22) !important; color:#4ade80 !important; }',
		'.fw-root.fw-dark [style*="background:#fef3c7"] { background:rgba(217,119,6,.22) !important; color:#fbbf24 !important; }',
		'.fw-root.fw-dark [style*="background:#fee2e2"] { background:rgba(220,38,38,.22) !important; color:#f87171 !important; }',
		'.fw-root.fw-dark [style*="color:#b91c1c"] { color:#f87171 !important; }',
		'.fw-root.fw-dark [style*="color:#4338ca"] { color:#a5b4fc !important; }',
		'.fw-root.fw-dark [style*="color:#1d4ed8"], .fw-root.fw-dark [style*="color:#2563eb"] { color:#60a5fa !important; }',
		'.fw-root.fw-dark [style*="color:#047857"], .fw-root.fw-dark [style*="color:#15803d"], .fw-root.fw-dark [style*="color:#166534"], .fw-root.fw-dark [style*="color:#059669"] { color:#34d399 !important; }',
		'.fw-root.fw-dark [style*="color:#92400e"] { color:#fbbf24 !important; }',
		'.fw-tg-pill { display:inline-flex; align-items:center; gap:5px; font-size:12px; font-weight:600; padding:4px 10px; border-radius:999px; background:rgba(14,165,233,.12); color:#0284c7 !important; text-decoration:none !important; border:1px solid rgba(14,165,233,.28); transition:background .15s; }',
		'.fw-tg-pill:hover { background:rgba(14,165,233,.22); }',
		'.fw-root.fw-dark .fw-tg-pill { background:rgba(56,189,248,.16); color:#38bdf8 !important; border-color:rgba(56,189,248,.35); }',
		'.fw-root button[style*="background:#fff"] { background:var(--fw-sub) !important; color:var(--fw-text) !important; }',
		'.fw-root button[style*="background:#eff6ff"] { background:rgba(37,99,235,.22) !important; color:var(--fw-text) !important; }',
		'.fw-root button[style*="background:#ecfdf5"] { background:rgba(5,150,105,.24) !important; color:var(--fw-text) !important; }',
		'.fw-root button[style*="background:#f5f3ff"] { background:rgba(139,92,246,.22) !important; color:var(--fw-text) !important; }',
		'.fw-root *, .fw-root *::before, .fw-root *::after { box-sizing:border-box; }',
		'.fw-header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:6px; }',
		'.fw-tabs { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px; }',
		'.fw-tabs .btn { min-height:34px; font-weight:600; }',
		'.fw-kpi-grid { display:grid; grid-template-columns:repeat(4, minmax(0, 1fr)); gap:12px; margin-bottom:14px; }',
		'.fw-kpi-card { min-width:0; background:var(--fw-card); border:1px solid var(--fw-border); border-radius:10px; padding:14px 16px; }',
		'.fw-kpi-val { font-size:clamp(19px, 1.45vw, 26px); font-weight:700; color:var(--fw-text) !important; font-variant-numeric:tabular-nums; line-height:1.2; }',
		'.fw-toolbar { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; background:var(--fw-card); border:1px solid var(--fw-border); border-radius:10px; padding:10px 16px; margin-bottom:14px; }',
		'.fw-toolbar-controls { display:flex; gap:10px; align-items:center; flex-wrap:wrap; }',
		'.fw-active-body { display:flex; flex-wrap:nowrap; gap:6px; align-items:flex-start; width:100%; overflow-x:auto; -webkit-overflow-scrolling:touch; }',
		'.fw-dual-body { display:grid; grid-template-columns:repeat(3, minmax(0, 1fr)); gap:16px; align-items:start; }',
		'.fw-dual-svg { width:176px; height:176px; max-width:none; }',
		'.fw-two-col { display:grid; grid-template-columns:repeat(2, minmax(0, 1fr)); gap:14px; margin-top:14px; align-items:stretch; }',
		'.fw-three-col { display:grid; grid-template-columns:repeat(3, minmax(0, 1fr)); gap:14px; margin-top:14px; align-items:stretch; }',
        '.fw-flow-four { display:grid; grid-template-columns:repeat(4, minmax(0, 1fr)); gap:14px; margin-top:14px; align-items:stretch; } @media(max-width:1400px){.fw-flow-four{grid-template-columns:repeat(2,minmax(0,1fr));}} @media(max-width:700px){.fw-flow-four{grid-template-columns:1fr;}}',
		'.fw-term-grid { display:grid; grid-template-columns:repeat(auto-fill, minmax(320px, 1fr)); gap:12px; }',
		'.fw-sec-cards { display:grid; grid-template-columns:repeat(4, minmax(0, 1fr)); gap:12px; margin-bottom:16px; }',
		'.fw-sec-tri { display:grid; grid-template-columns:1.35fr 1fr 1fr; gap:20px; padding-top:4px; }',
		'.fw-table-wrap { width:100%; overflow-x:auto; -webkit-overflow-scrolling:touch; }',
		'.fw-table-wrap table { width:100%; min-width:560px; }',
		'.fw-modal-dialog { background:var(--bg, var(--background-color-high, #fff)); color:var(--text, var(--text-color-highest, inherit)); border:1px solid var(--border-color, rgba(128,128,128,0.28)); border-radius:12px; width:min(860px, 95vw); max-height:86vh; display:flex; flex-direction:column; box-shadow:0 20px 50px rgba(0,0,0,.35); }',

		/* 32-inch 4K / Ultrawide (>= 2400px) */
		'@media (min-width: 2400px) {',
		'  .fw-root { max-width:2280px; font-size:15px; }',
		'  .fw-kpi-grid, .fw-two-col, .fw-three-col { gap:18px; }',
		'  .fw-kpi-card { padding:18px 22px; }',
		'  .fw-kpi-val { font-size:28px; }',
		'  .fw-dual-body { gap:24px; }',
		'  .fw-dual-svg { width:210px; height:210px; }',
		'  .fw-term-grid { grid-template-columns:repeat(auto-fill, minmax(380px, 1fr)); gap:16px; }',
		'}',

		/* 27-inch QHD (1921px - 2399px) */
		'@media (min-width: 1921px) and (max-width: 2399px) {',
		'  .fw-root { max-width:2060px; font-size:14.5px; }',
		'  .fw-kpi-grid, .fw-two-col, .fw-three-col { gap:16px; }',
		'  .fw-kpi-card { padding:16px 18px; }',
		'  .fw-dual-svg { width:195px; height:195px; }',
		'  .fw-term-grid { grid-template-columns:repeat(auto-fill, minmax(350px, 1fr)); gap:14px; }',
		'}',

		/* 23-inch / 24-inch 1080p (1360px - 1920px) */
		'@media (min-width: 1360px) and (max-width: 1920px) {',
		'  .fw-dual-svg { width:165px; height:165px; }',
		'  .fw-dual-body { gap:14px; }',
		'}',

		/* Compact desktop / Landscape tablet (900px - 1359px) */
		'@media (max-width: 1359px) {',
		'  .fw-kpi-grid { grid-template-columns:repeat(2, minmax(0, 1fr)); }',
		'  .fw-dual-body { grid-template-columns:repeat(2, minmax(0, 1fr)); }',
		'  .fw-two-col { grid-template-columns:1fr; }',
		'  .fw-three-col { grid-template-columns:repeat(2, minmax(0, 1fr)); }',
		'  .fw-sec-tri { grid-template-columns:1fr 1fr; }',
		'}',

		/* Portrait tablet & Mobile (<= 768px) */
		'@media (max-width: 768px) {',
		'  .fw-root { padding:0 2px; }',
		'  .fw-header h2 { font-size:18px; }',
		'  .fw-tabs { flex-wrap:nowrap; overflow-x:auto; -webkit-overflow-scrolling:touch; padding-bottom:4px; }',
		'  .fw-tabs .btn { flex:none; min-height:38px; padding:6px 14px; font-size:13px; }',
		'  .fw-kpi-grid { grid-template-columns:repeat(2, minmax(0, 1fr)); gap:8px; }',
		'  .fw-kpi-card { padding:11px 12px; }',
		'  .fw-kpi-val { font-size:19px; }',
		'  .fw-toolbar { padding:10px 12px; flex-direction:column; align-items:stretch; }',
		'  .fw-toolbar-controls { width:100%; }',
		'  .fw-toolbar-controls select, .fw-toolbar-controls input { width:100% !important; max-width:100% !important; }',
		'  .fw-active-body > div { flex:0 0 68px !important; }',
		'  .fw-dual-body { grid-template-columns:1fr; gap:20px; }',
		'  .fw-three-col { grid-template-columns:1fr; }',
		'  .fw-dual-inner { flex-direction:column; align-items:center !important; }',
		'  .fw-dual-svg { width:195px; height:195px; }',
		'  .fw-dual-legend { width:100%; max-height:220px !important; }',
		'  .fw-term-grid { grid-template-columns:1fr; }',
		'  .fw-sec-cards { grid-template-columns:repeat(2, minmax(0, 1fr)); gap:8px; }',
		'  .fw-sec-tri { grid-template-columns:1fr; gap:14px; }',
		'  .fw-table-wrap .td, .fw-table-wrap .th { padding:6px 8px; font-size:12px; }',
		'  .fw-modal-dialog { width:96vw; max-height:90vh; }',
		'}',

		/* Small Phone (<= 400px) */
		'@media (max-width: 400px) {',
		'  .fw-kpi-grid, .fw-sec-cards { grid-template-columns:1fr; }',
		'  .fw-dual-svg { width:175px; height:175px; }',
		'}'
	].join('\n');
	var st = document.createElement('style');
	st.id = 'fw-responsive-css';
	st.textContent = css;
	document.head.appendChild(st);
}

function makeKpi(title, val, sub, color, rightNode) {
	return E('div', {
		class: 'fw-kpi-card',
		style: 'border-top:3px solid ' + color + ';'
	}, [
		E('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px;flex-wrap:wrap;' }, [
			E('div', { style: 'font-size:12px;color:#64748b;' }, title),
			rightNode || ''
		]),
		E('div', { class: 'fw-kpi-val' }, val),
		E('div', { style: 'font-size:12px;color:#64748b;margin-top:4px;line-height:1.4;' }, sub)
	]);
}

var SVG_NS = 'http://www.w3.org/2000/svg';
function S(tag, attrs, children) {
	var el = document.createElementNS(SVG_NS, tag);
	Object.keys(attrs || {}).forEach(function(k) {
		if (attrs[k] === undefined || attrs[k] === null) return;
		if (typeof attrs[k] === 'function') { el.addEventListener(k, attrs[k]); return; }
		if (k === 'style') el.setAttribute('style', attrs[k]);
		else el.setAttribute(k, attrs[k]);
	});
	if (children !== undefined) {
		var arr = Array.isArray(children) ? children : [children];
		arr.forEach(function(c) {
			if (c === undefined || c === null || c === '') return;
			if (typeof c === 'string') el.appendChild(document.createTextNode(c));
			else el.appendChild(c);
		});
	}
	return el;
}

var _flowTipEl = null;
function flowTipRows(a) {
	var lf = (a && a.last_flow) || null;
	if (!lf) return null;
	var d = new Date((lf.ts || 0) * 1000);
	var pad = function(n) { return (n < 10 ? '0' : '') + n; };
	var when = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' +
		pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
	return [
		['访问时间:', when],
		['用户名:', (lf.user || '-') + (lf.mac ? ' (' + lf.mac + ')' : '')],
		['源IP地址:', lf.src || '-'],
		['目的IP地址:', lf.dst || '-'],
		['协议:', lf.proto || '-'],
		['源端口:', String(lf.sport != null ? lf.sport : '-')],
		['目的端口:', String(lf.dport != null ? lf.dport : '-')]
	];
}

function ensureFlowTip() {
	if (_flowTipEl && _flowTipEl.parentNode) return _flowTipEl;
	var tip = E('div', { class: 'fw-tooltip' });
	document.body.appendChild(tip);
	_flowTipEl = tip;
	return tip;
}

function renderFlowTip(a) {
	var tip = ensureFlowTip();
	var rows = flowTipRows(a);
	if (!rows) { tip.style.display = 'none'; return false; }
	tip.innerHTML = '';
	tip.appendChild(E('div', { class: 'fw-tooltip-title' }, [
		appIcon(a.app, 18), E('span', {}, a.app)
	]));
	rows.forEach(function(r) {
		tip.appendChild(E('div', { style: 'display:flex;justify-content:space-between;gap:18px;white-space:nowrap;' }, [
			E('span', { class: 'fw-tooltip-k' }, r[0]),
			E('span', { class: 'fw-tooltip-v' }, r[1])
		]));
	});
	tip.style.display = 'block';
	return true;
}

function placeFlowTip(ev) {
	var tip = _flowTipEl;
	if (!tip || tip.style.display === 'none') return;
	var w = tip.offsetWidth, h = tip.offsetHeight;
	var x = ev.clientX + 14, y = ev.clientY + 16;
	if (x + w > window.innerWidth - 10) x = ev.clientX - w - 14;
	if (y + h > window.innerHeight - 10) y = ev.clientY - h - 16;
	tip.style.left = Math.max(8, x) + 'px';
	tip.style.top = Math.max(8, y) + 'px';
}

function hideFlowTip() {
	if (_flowTipEl) _flowTipEl.style.display = 'none';
}

function editingField() {
	var el = document.activeElement;
	return !!(el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName)));
}

function terminalApps(term, apps) {
	return (apps || []).map(function(a) {
		return Object.assign({}, a, {
			total: Number(a.up || 0) + Number(a.down || 0),
			devices: [term.name || term.ip]
		});
	});
}

// 终端仅下发排行前 20 项。未识别可能在榜内，也可能不在，只使用一次全量计数。
function appDistribution(apps, field, term) {
	var rows = [], known = 0, unknown = 0;
	apps.forEach(function(a) {
		var n = Number(a[field]);
		if (!(n > 0)) return;
		if (a.app === '未识别') unknown += n;
		else {
			rows.push({ name: a.app, val: n });
			known += n;
		}
	});
	if (term) {
		var all = Number(term[field]);
		var fullUnknown = term[field === 'total' ? 'unknown_bytes' : 'unknown_dur_sec'];
		if (fullUnknown != null && Number(fullUnknown) >= 0 && known + Number(fullUnknown) <= all) {
			unknown = Number(fullUnknown);
			var rest = all - known - unknown;
			if (rest > 0) rows.push({ name: '其他已识别', val: rest, isOther: true });
		} else if (all > known + unknown) {
			rows.push({ name: '其余未细分', val: all - known - unknown, isOther: true });
		}
	}
	if (unknown > 0) rows.push({ name: '未识别', val: unknown });
	return rows;
}

function recognizedPercent(rows) {
	var total = 0, unknown = 0;
	for (var i = 0; i < rows.length; i++) {
		if (rows[i].name === '其余未细分') return '—';
		total += rows[i].val;
		if (rows[i].name === '未识别' || rows[i].name === 'OpenClash 加密') unknown += rows[i].val;
	}
	return total > 0 ? (100 * (total - unknown) / total).toFixed(1) + '%' : '—';
}

function samplePercent(sample, field) {
	return sample && Number(sample.total_bytes) > 0 && Number.isFinite(Number(sample[field]))
		? Number(sample[field]).toFixed(2) + '%' : '—';
}

function liveApps(view) {
	var lv = view._liveData;
	if (!lv || Date.now() - view._liveAt > 8000) return null;
	if (view.overviewTerm !== '*')
		return lv.active_by_terminal ? (lv.active_by_terminal[view.overviewTerm] || []) : null;
	if (Array.isArray(lv.active_apps)) return lv.active_apps;
	return (lv.app_windows || {})[view.overviewWindow] || null;
}

function makeBar(labelNode, pct, right, color, subLeft, subRight) {
	pct = Math.max(0, Math.min(100, Number(pct || 0)));
	var children = [
		E('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:12.5px;margin-bottom:' + (subLeft || subRight ? '2px;' : '4px;') }, [
			typeof labelNode === 'string'
				? E('span', { style: 'font-weight:500;color:#1e293b;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;' }, labelNode)
				: labelNode,
			E('span', { style: 'color:#0f172a;font-weight:600;font-variant-numeric:tabular-nums;white-space:nowrap;flex:none;' }, right)
		])
	];
	if (subLeft || subRight) {
		children.push(E('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:11px;color:#64748b;margin-bottom:4px;' }, [
			E('span', { style: 'white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;', title: subLeft || '' }, subLeft || ''),
			E('span', { style: 'white-space:nowrap;flex:none;font-variant-numeric:tabular-nums;' }, subRight || '')
		]));
	}
	children.push(E('div', { style: 'height:6px;background:#e2e8f0;border-radius:4px;overflow:hidden;' }, [
		E('div', { style: 'height:100%;width:' + pct.toFixed(2) + '%;background:' + color + ';' })
	]));
	return E('div', { style: 'margin-bottom:10px;' }, children);
}

function openSecDetailModal(title, periodTxt, topRows, eventRows, onBanIp) {
	var prev = document.querySelector('.fw-sec-modal-bg');
	if (prev) prev.remove();

	function copyText(txt) {
		if (navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard.writeText(txt);
			ui.addNotification(null, E('p', '已复制 IP: ' + txt), 'info');
		}
	}

	var topTbl = topRows.length ? E('table', { class: 'table', style: 'font-size:12.5px;margin-bottom:14px;' }, [
		E('tr', { class: 'tr table-titles' }, [
			E('th', { class: 'th' }, '来源 IP（点击复制）'),
			E('th', { class: 'th' }, '归属地区'),
			E('th', { class: 'th' }, '次数'),
			E('th', { class: 'th' }, '最近触发'),
			E('th', { class: 'th' }, '快捷处置')
		])
	].concat(topRows.map(function(r) {
		return E('tr', { class: 'tr' }, [
			E('td', {
				class: 'td',
				style: 'font-family:monospace;font-weight:600;color:#2563eb;cursor:pointer;',
				click: function() { copyText(r[0]); }
			}, r[0]),
			E('td', { class: 'td' }, r[1] || '未知'),
			E('td', { class: 'td', style: 'font-weight:700;' }, String(r[2])),
			E('td', { class: 'td' }, fmtStamp(r[3])),
			E('td', { class: 'td' }, E('button', {
				class: 'btn cbi-button cbi-button-remove',
				style: 'padding:2px 8px;font-size:12px;',
				click: function() { onBanIp(r[0], title + '攻击源封禁'); }
			}, '永久拉黑'))
		]);
	}))) : E('div', { style: 'color:#94a3b8;padding:8px 0;' }, '暂无来源 IP 聚合记录');

	var evTbl = eventRows.length ? E('table', { class: 'table', style: 'font-size:12.5px;' }, [
		E('tr', { class: 'tr table-titles' }, [
			E('th', { class: 'th' }, '时间'),
			E('th', { class: 'th' }, '来源 IP'),
			E('th', { class: 'th' }, '地区'),
			E('th', { class: 'th' }, '协议 / 端口'),
			E('th', { class: 'th' }, '事件详情')
		])
	].concat(eventRows.map(function(r) {
		return E('tr', { class: 'tr' }, [
			E('td', { class: 'td', style: 'white-space:nowrap;' }, fmtStamp(r[0])),
			E('td', {
				class: 'td',
				style: 'font-family:monospace;cursor:pointer;color:#2563eb;',
				click: function() { copyText(r[2]); }
			}, r[2]),
			E('td', { class: 'td' }, r[3] || '未知'),
			E('td', { class: 'td', style: 'font-family:monospace;' }, r[4] || '-'),
			E('td', { class: 'td' }, r[5] || '-')
		]);
	}))) : E('div', { style: 'color:#94a3b8;padding:8px 0;' }, '暂无最近事件明细');

	var bg = E('div', {
		class: 'fw-sec-modal-bg',
		style: 'position:fixed;inset:0;z-index:9999;background:rgba(15,23,42,.52);backdrop-filter:blur(2px);display:flex;align-items:center;justify-content:center;'
	}, [
		E('div', {
			class: 'fw-modal-dialog'
		}, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;padding:14px 18px;border-bottom:1px solid #e2e8f0;gap:8px;' }, [
				E('h4', { style: 'margin:0;font-size:15px;font-weight:700;' }, title + ' · ' + periodTxt),
				E('button', {
					class: 'btn cbi-button',
					click: function() { bg.remove(); }
				}, '关闭')
			]),
			E('div', { style: 'padding:14px 18px;overflow:auto;' }, [
				E('h5', { style: 'margin:0 0 8px;font-size:13px;color:#475569;' }, '来源 IP 排行（Top 30）'),
				E('div', { class: 'fw-table-wrap' }, [topTbl]),
				E('h5', { style: 'margin:10px 0 8px;font-size:13px;color:#475569;' }, '最近事件流水（最新 100 条）'),
				E('div', { class: 'fw-table-wrap' }, [evTbl])
			])
		])
	]);
	bg.addEventListener('click', function(ev) { if (ev.target === bg) bg.remove(); });
	document.body.appendChild(bg);
}

return view.extend({
	activeTab: 'overview',
	overviewWindow: '24h',
	recogRange: '24h',
	tsMode: 'live',
	overviewTerm: '*',
	pieLeftTab: 'bytes',
	pieRightTab: 'all_apps',
	rankBy: 'bytes',
	bottomBy: 'layer',
	durPctMode: false,
	trPctMode: false,
	policyFilter: 'all',
	policySearch: '',
	policyTerm: '*',
	secDays: 1,
	banipLogMode: 'k2',
	gatelyLogMode: 'all',
	lastData: null,
	appsData: null,
	logsData: null,
	secData: null,

	load: function() {
		return callStatus().then(function(st) {
			return [st || {}, null, null, null];
		});
	},

	_ensureTabData: function(tab) {
		var self = this;
		if (tab === 'signatures' && (!this.appsData || !this.logsData)) {
			if (this._loadingSig) return;
			this._loadingSig = true;
			Promise.all([
				this.appsData ? Promise.resolve(this.appsData) : callListApps(),
				this.logsData ? Promise.resolve(this.logsData) : callGetLogs()
			]).then(function(r) {
				self.appsData = r[0] || {};
				self.logsData = r[1] || {};
				self._loadingSig = false;
				if (self.activeTab === 'signatures') self.rerenderTabs();
			}).catch(function() { self._loadingSig = false; });
		} else if (tab === 'policies' && !this.appCatalog) {
			if (this._loadingCat) return;
			this._loadingCat = true;
			callAppCatalog().then(function(res) {
				self.appCatalog = (res && res.apps) || [];
				self._loadingCat = false;
				if (self.activeTab === 'policies' && self.catalogSearch && self._catalogMatches)
					self._catalogMatches(self.catalogSearch);
			}).catch(function() { self._loadingCat = false; });
		} else if (tab === 'firewall' && !this.secData) {
			if (this._loadingSec) return;
			this._loadingSec = true;
			callSecurityLogs(this.secDays || 1).then(function(res) {
				self.secData = res || {};
				self._loadingSec = false;
				if (self.activeTab === 'firewall') self.rerenderTabs();
			}).catch(function() { self._loadingSec = false; });
		}
	},

	switchTab: function(tab) {
		this.activeTab = tab;
		this._ensureTabData(tab);
		this.rerenderTabs();
	},

	// ==================================================================
	// TAB 1: 首页总览（应用使用时长分布饼状图 + 应用流量消耗分布饼状图，零 OAF 代码）
	// ==================================================================
	renderOverviewTab: function(data) {
		var self = this;
		var rec = data.recognition || {};
		var act = data.actions || {};
		var sig = data.signatures || {};
		var al = data.auto_learn || {};
		var fw = data.firewall || {};
		var cfg = data.config || {};
		var terminals = data.terminals || [];
		var allWin = data.app_windows || {};
		var perTerm = this.overviewTerm !== '*';
		var chosenT = perTerm && terminals.filter(function(t) { return t.ip === self.overviewTerm; })[0];
		// 单终端快照只覆盖近 24 小时，返回全网时恢复原先周期。
		var period = perTerm ? '24h' : this.overviewWindow;
		var winApps = perTerm ? (chosenT ? terminalApps(chosenT, (chosenT.apps || []).slice(0, 20)) : []) : (allWin[period] || []);
		var durationApps = chosenT && chosenT.duration_apps ? terminalApps(chosenT, chosenT.duration_apps) : winApps;

		var kpis = E('div', { class: 'fw-kpi-grid' }, [
			(function() {
				var cur = self.recogRange || 'live';
				var rw = (data.recognition_windows || {})[cur] || {};
				var hasW = (rw.total_bytes !== undefined);
				var pctN = samplePercent(hasW ? rw : rec, 'non_domain_pct');
				var lbl = ({ 'live': '实时(15秒)', '1h': '1小时', '3h': '3小时', '24h': '24小时', '7d': '7日', '31d': '31日' })[cur] || cur;
				var card = makeKpi('纯特征 / 行为识别率', pctN,
					cur === 'live' ? '最近 15 秒实时滑动窗口 · 不依赖域名' : ('滚动窗口 ' + lbl + ' · 不依赖域名'),
					'#2563eb');
				self._kpiNonDomVal = card.querySelector('.fw-kpi-val');
				return card;
			})(),
			(function() {
				var RANGES = [['live', '实时'], ['1h', '1H'], ['3h', '3H'], ['24h', '24H'], ['7d', '7天'], ['31d', '31天']];
				var cur = self.recogRange || 'live';
				var btns = E('div', { style: 'display:inline-flex;border:1px solid #e2e8f0;border-radius:6px;overflow:hidden;flex:0 0 auto;' },
					RANGES.map(function(r) {
						var on = (r[0] === cur);
						return E('button', {
							type: 'button',
							style: 'font-size:10.5px;line-height:1.55;padding:1px 5px;border:0;cursor:pointer;white-space:nowrap;' +
								(on ? 'background:#ecfdf5;color:#047857;font-weight:700;' : 'background:#fff;color:#64748b;font-weight:500;'),
							click: function() { self.recogRange = r[0]; self.rerenderTabs(); }
						}, r[1]);
					})
				);
				var rw = (data.recognition_windows || {})[cur] || {};
				var hasW = (rw.total_bytes !== undefined);
				var src = hasW ? rw : rec;
				var pct = samplePercent(src, 'total_pct');
				var label = ({ 'live': '实时', '1h': '1小时', '3h': '3小时', '24h': '24小时', '7d': '7日', '31d': '31日' })[cur] || cur;
				var sub = label + ' · ' + basis(src);
				var card = makeKpi('综合识别率', pct, sub, '#10b981', btns);
				self._kpiTotVal = card.querySelector('.fw-kpi-val');
				self._kpiTotSub = card.lastChild;
				return card;
			})(),
			makeKpi('特征总数 / 应用总数',
				Number(sig.signature_count || 0).toLocaleString() + ' / ' + Number(sig.app_count || 0).toLocaleString(),
				'终端 ' + terminals.length + ' 台 · 全网活跃 ' + (allWin['24h'] || []).filter(function(a) { return a.active_now; }).length + ' 个 · 自学习 +' + (al.total_learned_sigs || 0) + ' 条',
				'#8b5cf6'),
			(function() {
				var ns = data.native_security || {};
				var nIntercepts = Number(fw.total_intercepts || 0);
				var nBans = Number(ns.autoban_count || 0) + Number(fw.total_active_bans || 0);
				var nThreats = Number(ns.threat_count || 0);
				var hasLegacy = !!((fw.gately && fw.gately.detected) || (fw.banip && fw.banip.detected));
				return makeKpi(
					'安全防线（拦截 / 封禁 / 威胁库）',
					nIntercepts.toLocaleString() + ' / ' + nBans.toLocaleString() + ' / ' + nThreats.toLocaleString(),
					(hasLegacy ? 'FlowWall + Gately/banIP 联动' : 'FlowWall 原生防线') + ' · 拦截 / 封禁IP / 威胁库',
					'#f59e0b'
				);
			})()
		]);

		// Filter bar for Dual Pie Charts (Window + Terminal)
		var winSel = E('select', {
			class: 'cbi-input-select',
			style: 'width:130px;',
			change: function() { self.overviewWindow = winSel.value; self.rerenderTabs(); }
		}, [
			['1h', '近 1 小时'],
			['24h', '近 24 小时'],
			['7d', '近 7 天'],
			['31d', '近 31 天']
		].map(function(w) {
			var o = E('option', { value: w[0] }, w[1]);
			if (w[0] === period) o.selected = true;
			return o;
		}));
		if (perTerm) {
			winSel.disabled = true;
			winSel.title = '单终端仅提供近 24 小时统计';
		}

		var termSel = E('select', {
			class: 'cbi-input-select',
			style: 'width:210px;',
			change: function() { self.overviewTerm = termSel.value; self.rerenderTabs(); }
		}, [E('option', { value: '*' }, '全部终端 (' + terminals.length + ' 台)')].concat(
			terminals.map(function(t) {
				var label = (t.name && t.name !== t.ip) ? (t.name + ' (' + t.ip + ')') : t.ip;
				var o = E('option', { value: t.ip }, label);
				if (t.ip === self.overviewTerm) o.selected = true;
				return o;
			})
		));

		if (perTerm && !chosenT) {
			var missing = E('option', { value: self.overviewTerm }, self.overviewTerm + '（暂无数据）');
			termSel.appendChild(missing);
			missing.selected = true;
		}
		var filterToolbar = E('div', {
			class: 'fw-toolbar'
		}, [
			E('div', { style: 'font-weight:600;font-size:14px;color:#0f172a;' }, '应用时长与流量分布全景'),
			E('div', { class: 'fw-toolbar-controls' }, [
				E('span', { style: 'font-size:12.5px;color:#64748b;' }, '终端范围：'), termSel,
				E('span', { style: 'font-size:12.5px;color:#64748b;' }, '统计周期：'), winSel
			])
		]);

		// 环图与下方分层排行使用完全相同的类别和字节数。
		var _rl = (data.recognition_windows || {})[period] || {};
		var layerAliases = {
			tls_ja4: 'tls_ja3', tls_cert: 'tls_ja3', tls_alpn: 'tls_ja3', sni: 'domain_opt',
			flow_characteristic: 'flow_profile', peer_rtc: 'peer_p2p', peer_cdn_cluster: 'peer_p2p',
			behavior_p2p: 'peer_p2p', behavior_dht: 'peer_p2p'
		};
		var layerTotals = Object.create(null);
		Object.keys(_rl.layers || {}).forEach(function(k) {
			var key = layerAliases[k] || k;
			layerTotals[key] = (layerTotals[key] || 0) + Number(_rl.layers[k] || 0);
		});
		var layerMeta = LAYER_META.slice();
		Object.keys(layerTotals).forEach(function(k) {
			if (!layerMeta.some(function(m) { return m[0] === k; }))
				layerMeta.push([k, '其他识别 · ' + k, '#64748b']);
		});
		var _layerRows = layerMeta.map(function(m) {
			return { name: m[1], val: layerTotals[m[0]] || 0, color: m[2] };
		}).filter(function(r) { return r.val > 0; });

		// 三个独立环形图一排展示：
		// 1) 应用流量消耗 / 使用时长（合二为一标签切换）
		// 2) 全量应用流量识别分布（仪表盘同款大图，独立一格）
		// 3) 识别分层流量占比（独立一格）
		var pLeft = self.pieLeftTab || 'bytes';
		var leftTabs = E('div', { style: 'display:inline-flex;border:1px solid #e2e8f0;border-radius:999px;overflow:hidden;' }, [
			['bytes', '流量消耗'],
			['dur', '使用时长']
		].map(function(t) {
			var on = (pLeft === t[0]);
			return E('button', {
				type: 'button',
				style: 'font-size:11px;height:24px;min-height:0;line-height:22px;padding:0 10px;margin:0;border:0;cursor:pointer;display:inline-flex;align-items:center;' +
					(on ? 'background:#eff6ff;color:#1d4ed8;font-weight:700;' : 'background:#fff;color:#64748b;font-weight:500;'),
				click: function() { self.pieLeftTab = t[0]; self.rerenderTabs(); }
			}, t[1]);
		}));

		var wan = perTerm ? null : _rl.wan;
		var sampled = winApps.reduce(function(n, row) { return n + Number(row.total || 0); }, 0);
		var trafficApps = perTerm ? winApps : withWanGap(winApps, _rl);
		var appRows = appDistribution(trafficApps, 'total', chosenT);
		var appRecognized = recognizedPercent(appRows);
		var layerRecognized = recognizedPercent(_layerRows);
		var wanSummary = '';
		if (wan) {
			var missing = Number(_rl.unsampled_bytes || 0);
			var excess = Number(_rl.excess_bytes || 0);
			var covPct = _rl.wan_coverage_pct != null ? Number(_rl.wan_coverage_pct).toFixed(1) + '%' : '—';
			var since = new Date(wan.since * 1000);
			var pad = function(n) { return ('0' + n).slice(-2); };
			var span = wan.complete ? period : '自 ' + (since.getMonth()+1) + '/' + since.getDate() + ' ' +
				pad(since.getHours()) + ':' + pad(since.getMinutes()) + ' 起';
			var diffText = excess > 0
				? ('采样超出 ' + fmtBytes(excess) + '（比值 ' + covPct + '）')
				: (missing > 0 ? ('待核实差额 ' + fmtBytes(missing) + '（比值 ' + covPct + '）') : ('比值 ' + covPct));
			var diffStyle = excess > 0 ? 'color:#d97706;font-weight:600;' : (missing === 0 ? 'color:#16a34a;font-weight:600;' : 'color:var(--fw-muted);');
			var pl = _rl.proxy_ledger || null;
			var proxyNode = '';
			if (pl && (pl.enc_total > 0 || pl.negative_anomaly)) {
				var pTip = '代理隧道附加流量及暂未归属的代理差额（外层 ↑' + fmtBytes(pl.outer_u) + ' ↓' + fmtBytes(pl.outer_d) +
					' / 内层 ↑' + fmtBytes(pl.inner_u) + ' ↓' + fmtBytes(pl.inner_d) + '）';
				if (pl.negative_anomaly) {
					proxyNode = E('span', { style: 'color:#d97706;font-weight:600;', title: pTip },
						'代理账本负偏差（↑' + fmtBytes(Math.abs(pl.signed_diff_u)) + ' ↓' + fmtBytes(Math.abs(pl.signed_diff_d)) + '）');
				} else {
					proxyNode = E('span', { style: 'color:var(--fw-muted);', title: pTip },
						'代理附加 ' + fmtBytes(pl.enc_total) + ' (' + Number(_rl.proxy_overhead_pct || 0).toFixed(1) + '%)');
				}
			}
			var lk = _rl.lan_kernel || null;
			var lanNode = '';
			if (lk && lk.total > 0) {
				lanNode = E('span', {
					style: 'color:#0284c7;font-weight:600;',
					title: 'nftables 内核级内网纯出网流量（严格排除局域网互访、路由管理与组播广播）：↓ ' + fmtBytes(lk.down) + ' ↑ ' + fmtBytes(lk.up)
				}, '内网纯出网 ' + fmtBytes(lk.total) + '（应用吻合 ' + Number(lk.app_coverage_pct || 0).toFixed(1) + '%）');
			}
			wanSummary = E('div', {
				style: 'display:flex;align-items:center;flex-wrap:wrap;gap:6px 20px;margin:12px 0 0;padding:10px 14px;border:1px solid var(--fw-border);border-radius:10px;font-size:13px;background:var(--fw-card);font-variant-numeric:tabular-nums;',
				title: '比较同一时段的出口实测流量与应用采样。已统计的代理与 DIRECT 流量不会再次计入应用总量。'
			}, [
				E('strong', {}, 'WAN 实测 ' + wanSize(wan.total)),
				E('span', {}, wan.dev + ' · ' + span),
				E('span', {}, '↓ ' + wanSize(wan.down) + '　↑ ' + wanSize(wan.up)),
				lanNode,
				E('strong', {}, '应用采样 ' + fmtBytes(sampled)),
				proxyNode,
				E('span', { style: diffStyle }, diffText),
				E('span', {}, '应用未识别 ' + fmtBytes(_rl.unknown_bytes))
			]);
		}

		var dualDonutCard = renderDualDonutCard({
			blocks: [
				pLeft === 'dur' ? {
					label: '应用使用时长分布',
					rightNode: leftTabs,
					rows: appDistribution(durationApps, 'dur_sec', chosenT),
					fmtVal: fmtDur,
					emptyText: '正在采集应用活跃时长…'
				} : {
					label: perTerm ? '终端应用流量' : '应用流量分布',
					centerLabel: perTerm ? '终端总流量' : '应用总流量',
					centerValue: fmtBytes(perTerm && chosenT ? chosenT.total : sampled),
					rightNode: leftTabs,
					rows: appRows,
					fmtVal: fmtBytes,
					emptyText: '正在采集应用流量消耗…'
				},
				{
					label: perTerm ? '终端应用分布 · 近 24 小时' : '全量应用识别 · ' + appRows.length + ' 项',
					rows: appRows,
					fmtVal: fmtBytes,
					maxSlices: 0,
					hideVal: true,
					centerLabel: wan ? 'WAN 识别率' : '采样识别率',
					centerValue: appRecognized,
					emptyText: '正在采集全量应用识别数据…'
				},
				{
					label: '全网识别分层流量占比 · ' + period,
					rows: _layerRows,
					fmtVal: fmtBytes,
					centerLabel: '采样识别率',
					centerValue: layerRecognized,
					emptyText: '正在采集识别分层数据…'
				}
			]
		});

		// 活跃应用（图标在上、名称在下，横向一行，1 秒级刷新）
		function devLabel(a, maxN) {
			var ds = (a && a.devices) || [];
			if (!ds.length) return '';
			var shown = ds.slice(0, maxN || 3);
			return shown.join(' · ') + (ds.length > shown.length ? ' +' + (ds.length - shown.length) : '');
		}
		function pickActive(list) {
			var act = (list || []).filter(function(a) { return a.active_now && a.app && a.app !== '未识别'; });
			return act.slice(0, 16);
		}
		function buildActiveNodes(apps) {
			var nodes = apps.map(function(a) {
				var dl = devLabel(a, 2);
				return E('div', {
					style: 'display:flex;flex-direction:column;align-items:center;gap:4px;flex:1 1 0;min-width:0;cursor:default;',
					mouseenter: function(ev) { if (renderFlowTip(a)) placeFlowTip(ev); },
					mousemove: function(ev) { placeFlowTip(ev); },
					mouseleave: hideFlowTip
				}, [
					appIcon(a.app, 34),
					E('span', {
						style: 'font-size:11.5px;color:#334155;text-align:center;line-height:1.22;max-width:100%;white-space:normal;word-break:break-word;overflow-wrap:anywhere;'
					}, a.app),
					dl ? E('span', {
						style: 'font-size:10px;color:#94a3b8;text-align:center;line-height:1.15;max-width:100%;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;'
					}, dl) : ''
				]);
			});
			if (!nodes.length) nodes = [E('div', { style: 'color:#94a3b8;font-size:13px;padding:6px 0;' }, '正在采集活跃应用…')];
			return { nodes: nodes, count: apps.length };
		}

		var activeTitle = E('div', { style: 'font-size:12.5px;font-weight:600;color:#64748b;margin-bottom:10px;' }, '活跃应用');
		var activeBody = E('div', { class: 'fw-active-body' });
		var activeStrip = E('div', {
			style: 'background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:12px 14px 14px;margin-top:14px;',
			mouseenter: function() { self._activeHover = true; },
			mouseleave: function() {
				if (self._paintActive !== paintActive) return;
				self._activeHover = false;
				hideFlowTip();
				if (self._statusPending && !editingField()) self.rerenderTabs();
				else paintActive(liveApps(self) || fallbackActive);
			}
		}, [activeTitle, activeBody]);

		var fallbackActive = chosenT ? terminalApps(chosenT, chosenT.apps) : winApps;
		var activeKey;
		function paintActive(list) {
			if (self._activeHover) return;
			var apps = pickActive(list);
			var key = JSON.stringify(apps.map(function(a) { return [a.app, a.devices, a.last_flow]; }));
			if (activeKey === key) return;
			activeKey = key;
			var built = buildActiveNodes(apps);
			activeTitle.textContent = '活跃应用 (' + built.count + ')';
			activeBody.innerHTML = '';
			built.nodes.forEach(function(n) { activeBody.appendChild(n); });
		}
		self._paintActive = paintActive;
		paintActive(liveApps(self) || fallbackActive);

		// 排行：单卡，右上角「时长 / 流量」切换
		var maxAppBytes = Math.max.apply(null, [1].concat(trafficApps.map(function(a) { return a.total || 0; })));
		var maxAppDur = Math.max.apply(null, [1].concat(durationApps.map(function(a) { return a.dur_sec || 0; })));

		function rankLabel(a, i) {
			return E('span', {
				style: 'display:inline-flex;align-items:center;gap:6px;font-weight:600;color:#0f172a;cursor:default;min-width:0;flex:1;overflow:hidden;',
				mouseenter: function(ev) { if (renderFlowTip(a)) placeFlowTip(ev); },
				mousemove: function(ev) { placeFlowTip(ev); },
				mouseleave: hideFlowTip
			}, [
				E('span', { style: 'font-size:11px;color:#94a3b8;width:16px;flex:none;' }, (i < 9 ? '0' : '') + (i + 1)),
				appIcon(a.app, 20),
				E('span', { style: 'white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;' }, a.app),
				a.category ? E('span', { style: 'font-size:10.5px;font-weight:400;padding:1px 6px;border-radius:999px;background:#f1f5f9;color:#475569;white-space:nowrap;flex:none;' }, a.category) : ''
			]);
		}

		var rankBy = self.rankBy || 'dur';
		var rankRows = (rankBy === 'dur' ? durationApps : trafficApps).slice().sort(function(a, b) {
			return rankBy === 'dur' ? ((b.dur_sec || 0) - (a.dur_sec || 0)) : ((b.total || 0) - (a.total || 0));
		}).slice(0, 10);

		var rankToggle = E('div', { style: 'display:flex;gap:6px;align-items:center;' }, [
			E('button', {
				type: 'button',
				style: 'font-size:12px;padding:3px 12px;border-radius:999px;border:1px solid ' + (rankBy === 'dur' ? '#c4b5fd' : '#e2e8f0') + ';background:' + (rankBy === 'dur' ? '#f5f3ff' : '#fff') + ';color:' + (rankBy === 'dur' ? '#6d28d9' : '#64748b') + ';font-weight:' + (rankBy === 'dur' ? '700' : '500') + ';cursor:pointer;',
				click: function() { self.rankBy = 'dur'; self.rerenderTabs(); }
			}, '时长'),
			E('button', {
				type: 'button',
				style: 'font-size:12px;padding:3px 12px;border-radius:999px;border:1px solid ' + (rankBy === 'bytes' ? '#93c5fd' : '#e2e8f0') + ';background:' + (rankBy === 'bytes' ? '#eff6ff' : '#fff') + ';color:' + (rankBy === 'bytes' ? '#1d4ed8' : '#64748b') + ';font-weight:' + (rankBy === 'bytes' ? '700' : '500') + ';cursor:pointer;',
				click: function() { self.rankBy = 'bytes'; self.rerenderTabs(); }
			}, '流量')
		]);

		var rankCard = E('div', { style: '' }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:8px;' }, [
				E('h4', { style: 'margin:0;font-size:15px;font-weight:700;' }, rankBy === 'dur' ? '应用时长排行（Top 10）' : '应用流量排行（Top 10）'),
				rankToggle
			]),
			rankRows.length ? E('div', {}, rankRows.map(function(a, i) {
				var primaryTxt = rankBy === 'dur' ? fmtDur(a.dur_sec) : fmtBytes(a.total);
				var subLeft = (a.devices && a.devices.length) ? ('👤 ' + devLabel(a, 3)) : '';
				var subRight = rankBy === 'dur'
					? ('↓' + fmtBytes(a.down) + ' ↑' + fmtBytes(a.up))
					: ('↓' + fmtBytes(a.down) + ' ↑' + fmtBytes(a.up) + ' · ' + fmtDur(a.dur_sec));
				var pctVal = rankBy === 'dur' ? ((a.dur_sec || 0) * 100) / maxAppDur : ((a.total || 0) * 100) / maxAppBytes;
				if (a.gap) {
					subLeft = '未采集 ' + fmtBytes(a.gap);
					subRight = '已采集未识别 ' + fmtBytes(a.total - a.gap);
				}
				return makeBar(rankLabel(a, i), pctVal, primaryTxt, rankBy === 'dur' ? '#8b5cf6' : '#3b82f6', subLeft, subRight);
			})) : E('div', { style: 'color:#94a3b8;font-size:13px;' }, '等待首个周期统计数据…')
		]);

		var tot = Number(_rl.total_bytes || 0);
		var layerRows = _layerRows.slice().sort(function(a, b) {
			if (a.name === '未识别') return 1;
			if (b.name === '未识别') return -1;
			return b.val - a.val;
		});
		var layerCard = E('div', { style: 'min-width:0;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;' }, [
			E('h4', { style: 'margin:0 0 12px 0;font-size:15px;font-weight:700;' }, '识别引擎命中分层 · 全网 ' + period),
			E('div', {}, layerRows.length ? layerRows.map(function(r) {
				var pct = tot > 0 ? r.val * 100 / tot : 0;
				return makeBar(r.name, pct, fmtBytes(r.val) + ' (' + pct.toFixed(2) + '%)', r.color);
			}) : ['暂无分层数据'])
		]);
        var unknownItems = ((data.unknown_windows && data.unknown_windows[period]) || data.unknown_top || []).slice();
        var unknownListed = unknownItems.reduce(function(n, u) { return n + Number(u.bytes || 0); }, 0);
        var windowTotal = Number(_rl.total_bytes || 0), windowUnknown = Number(_rl.unknown_bytes || 0);
        var unknownDenom = Math.max(windowUnknown, unknownListed);
        var unknownShare = windowTotal > 0 ? (100 * windowUnknown / windowTotal).toFixed(2) + '%' : '—';
        var unknownRows = unknownItems.map(function(u) {
            var addr = String(u.dst || '');
            var target = (u.host ? u.host + ' · ' : '') + (addr.indexOf(':') >= 0 ? '[' + addr + ']' : addr) + ':' + u.dport + ' ' + (u.proto || '');
            var b = Number(u.bytes || 0);
            var share = unknownDenom > 0 ? 100 * b / unknownDenom : 0;
            return makeBar(target, share, fmtBytes(b) + ' · ' + share.toFixed(1) + '%', '#ef4444');
        });
        var unknownCard = E('div', { style: 'min-width:0;display:flex;flex-direction:column;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;' }, [
            E('h4', { style: 'margin:0 0 12px 0;font-size:15px;font-weight:700;flex:none;' }, '全部未识别流量明细（' + unknownItems.length + ' 项）'),
            E('div', { style: 'font-size:12px;color:#64748b;margin-bottom:8px;flex:none;' }, '全网 ' + period + ' 未识别总计 ' + fmtBytes(windowUnknown) + ' · 占采样 ' + unknownShare),
            unknownRows.length ? E('div', { style: 'flex:1 1 0;min-height:260px;max-height:640px;overflow-y:auto;padding-right:4px;' }, unknownRows) : E('div', { style: 'font-size:13px;color:#94a3b8;' }, '当前无未识别流量')
        ]);

		var dist = act.distribution || [];
		var actCard = E('div', { style: 'min-width:0;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;' }, [
			E('h4', { style: 'margin:0 0 12px 0;font-size:15px;font-weight:700;' }, '全网动作分布 · 启动后采样'),
			E('div', {}, dist.length ? dist.map(function(it) {
				return makeBar(it[0], it[3], '↑' + fmtBytes(it[1]) + ' ↓' + fmtBytes(it[2]) + ' (' + it[3] + '%)', ACT_COLORS[it[0]] || '#64748b');
			}) : [E('div', { style: 'color:#94a3b8;font-size:13px;' }, '等待活跃流动作采样…')])
		]);

		return E('div', {}, [
			kpis,
			filterToolbar,
			activeStrip,
			wanSummary,
			dualDonutCard,
			E('div', { class: 'fw-flow-four' }, [
				E('div', { style: 'min-width:0;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;' }, [rankCard]),
				unknownCard,
				layerCard,
				actCard
			])
		]);
	},

	// ==================================================================
	// TAB 2: 特征库（对标「智能流量识别」页面样式，删除同步到 OAF 按钮，保留自动化更新日志）
	// ==================================================================
	renderSignaturesTab: function(data, appsData, logsData) {
		var self = this;
		var sig = data.signatures || {};
		var rec = data.recognition || {};
		var al = data.auto_learn || {};
		var cfg = data.config || {};
		var snaps = data.snapshots || [];
		var cronList = data.cron || [];
		var ur = (appsData && appsData.user_rules) || { aliases: {}, domains: {} };
		var aliases = Object.assign({}, ur.aliases || {});
		var udomains = Object.assign({}, ur.domains || {});

		var badge = E('span', {
			style: 'display:inline-block;padding:3px 10px;border-radius:999px;background:' +
				(al.last_learn_ok !== false ? '#dcfce7;color:#15803d;' : '#fee2e2;color:#b91c1c;') +
				'font-size:12px;font-weight:600;margin-left:10px;'
		}, al.last_learn_ok !== false ? '自动守护正常' : '上次更新异常');

		var overviewCards = E('div', { style: 'display:flex;flex-wrap:wrap;gap:12px;margin:12px 0 14px;' }, [
			(function() {
				var rw = (data.recognition_windows || {})['24h'] || {};
				var src = rw.total_bytes !== undefined ? rw : rec;
				return makeKpi('综合流量识别率（24小时滚动）', samplePercent(src, 'total_pct'),
					'24h ' + basis(src) + ' ' + fmtBytes(src.total_bytes || 0) + ' · 未识别 ' + fmtBytes(src.unknown_bytes || 0), '#16a34a');
			})(),
			makeKpi('纯特征 / 非域名识别率', samplePercent((data.recognition_windows || {})['24h'] || rec, 'non_domain_pct'),
				'AC 字节特征 + nDPI 七层 + 专属服务端 IP', '#2563eb'),
			makeKpi('本地持续自学习增长', '+' + String(al.total_learned_sigs || 0) + ' 条',
				'非域名 IP/L7 特征 ' + (al.learned_non_domain || 0) + ' 条 · CNAME 溯源 ' + (al.learned_cname_domains || 0) + ' 条', '#8b5cf6'),
			makeKpi('无上限特征库总规模', String(sig.signature_count || 0) + ' 条',
				(sig.category_count || 0) + ' 个分类 · ' + (sig.app_count || 0) + ' 个应用 · 最长 ' + (sig.ac_max_pattern_len || 0) + 'B', '#0ea5e9')
		]);

		var infoBox = E('div', {
			style: 'font-size:12.5px;line-height:1.75;padding:10px 14px;border-radius:8px;background:#f8fafc;border:1px solid #e2e8f0;margin-bottom:14px;'
		}, [
			E('div', {}, [E('strong', {}, '最近在线更新：'), fmtDateTime(al.last_online_ts), ' — ', al.last_online_msg || '尚未执行']),
			E('div', {}, [E('strong', {}, '最近本地自学习：'), fmtDateTime(al.last_learn_ts), ' — ', al.last_learn_msg || '等待执行']),
			E('div', {}, [E('strong', {}, '定时计划：'), cronList.length ? cronList.join('  |  ') : '守护进程内置每 10 分钟自学习已启用'])
		]);

		var btnOnline = E('button', {
			class: 'btn cbi-button cbi-button-action',
			click: function() {
				btnOnline.disabled = true;
				btnOnline.textContent = '正在在线更新…';
				callUpdateOnline().then(function(res) {
					ui.addNotification(null, E('p', res.message || '在线更新完成'), res.ok ? 'info' : 'error');
					btnOnline.disabled = false;
					btnOnline.textContent = '立即在线更新特征库';
					self.reloadAll();
				}).catch(function() { btnOnline.disabled = false; btnOnline.textContent = '立即在线更新特征库'; });
			}
		}, '立即在线更新特征库');

		var btnLearn = E('button', {
			class: 'btn cbi-button cbi-button-apply',
			click: function() {
				btnLearn.disabled = true;
				callLearnNow().then(function(res) {
					ui.addNotification(null, E('p', res.message || '自学习完成'), res.ok ? 'info' : 'error');
					btnLearn.disabled = false;
					self.reloadAll();
				}).catch(function() { btnLearn.disabled = false; });
			}
		}, '立即本地自学习');

		var btnRollback = E('button', {
			class: 'btn cbi-button cbi-button-reset',
			click: function() {
				if (!confirm('确认回滚特征库至上一安全快照？')) return;
				callRollback('').then(function(res) {
					ui.addNotification(null, E('p', res.message || '已回滚'), res.ok ? 'info' : 'error');
					self.reloadAll();
				});
			}
		}, '回滚上一快照');

		var btnSyncAssets = E('button', {
			class: 'btn cbi-button cbi-button-apply',
			click: function() {
				btnSyncAssets.disabled = true;
				btnSyncAssets.textContent = '正在同步图标与特征…';
				callSyncUserAssets().then(function(res) {
					ui.addNotification(null, E('p', res.message || '同步完成'), res.ok ? 'info' : 'error');
					btnSyncAssets.disabled = false;
					btnSyncAssets.textContent = '同步本机图标与特征';
					self.reloadAll();
				}).catch(function() {
					btnSyncAssets.disabled = false;
					btnSyncAssets.textContent = '同步本机图标与特征';
				});
			}
		}, '同步本机图标与特征');

		var btnRefresh = E('button', {
			class: 'btn cbi-button',
			click: function() { self.reloadAll(); }
		}, '刷新状态');

		// 1. Overview Section
		var secOverview = E('div', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;margin-bottom:14px;' }, [
			E('div', { style: 'display:flex;align-items:center;flex-wrap:wrap;' }, [
				E('h3', { style: 'margin:0;font-size:16px;' }, '实时识别概览'),
				badge
			]),
			overviewCards,
			infoBox,
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:10px;' }, [btnOnline, btnLearn, btnSyncAssets, btnRollback, btnRefresh])
		]);

		// 2. Automated Schedule & Engine Policy Section
		var chkOnline = E('input', { type: 'checkbox', checked: cfg.online_update_enabled !== false ? 'checked' : null });
		var selSched = E('select', { class: 'cbi-input-select', style: 'width:160px;' }, [
			['6h', '每 6 小时'], ['12h', '每 12 小时'], ['daily', '每天一次（推荐）'], ['3d', '每 3 天一次'], ['weekly', '每周一次']
		].map(function(x) {
			var o = E('option', { value: x[0] }, x[1]);
			if ((cfg.online_schedule || 'daily') === x[0]) o.selected = true;
			return o;
		}));
		var selHour = E('select', { class: 'cbi-input-select', style: 'width:110px;' },
			Array.from({ length: 24 }, function(_, hr) {
				var lbl = (hr < 10 ? '0' : '') + hr + ':35';
				var o = E('option', { value: String(hr) }, lbl);
				if (Number(cfg.online_update_hour != null ? cfg.online_update_hour : 4) === hr) o.selected = true;
				return o;
			})
		);
		var chkAutoLearn = E('input', { type: 'checkbox', checked: cfg.auto_learn_enabled !== false ? 'checked' : null });
		var selLearnIv = E('select', { class: 'cbi-input-select', style: 'width:150px;' }, [
			['10', '每 10 分钟（推荐）'], ['15', '每 15 分钟'], ['30', '每 30 分钟'], ['60', '每 60 分钟']
		].map(function(x) {
			var o = E('option', { value: x[0] }, x[1]);
			if (String(cfg.auto_learn_interval_min || 10) === x[0]) o.selected = true;
			return o;
		}));
		var chkNoDom = E('input', { type: 'checkbox', checked: cfg.strict_no_domain ? 'checked' : null });
		var chkBt = E('input', { type: 'checkbox', checked: cfg.bt_correlate !== false ? 'checked' : null });
		var perfInfo = data.perf || {};
		var selPerf = E('select', { class: 'cbi-input-select', style: 'width:190px;' }, [
			['auto', '自动硬件适配（推荐）'],
			['high', '高性能（x86 / ≥1G内存）'],
			['balanced', '均衡（中端 ARM）'],
			['lite', '轻量节能（低配/512M路由）']
		].map(function(x) {
			var o = E('option', { value: x[0] }, x[1]);
			if ((cfg.perf_profile || 'auto') === x[0]) o.selected = true;
			return o;
		}));

		var secSchedule = E('div', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;margin-bottom:14px;' }, [
			E('h4', { style: 'margin:0 0 10px 0;font-size:15px;' }, '软件版本与在线更新（GitHub Release · 多镜像加速）'),
			(function() {
				var autoUpdOn = !!(cfg.self_update_enabled);
				var updStatusEl = E('div', { style: 'font-size:12.5px;color:#64748b;margin-top:8px;' },
					self._updateInfo
						? (self._updateInfo.message || '')
						: ('当前更新方式：' + (autoUpdOn ? '自动模式（每天 04:50 自动拉取并安装新版）' : '手动模式（按需点击下方按钮检测与升级）')));
				var notesBox = E('div', { style: 'margin-top:8px;' });
				var paintUpdateInfo = function(info) {
					self._updateInfo = info;
					notesBox.innerHTML = '';
					if (!info) return;
					updStatusEl.textContent = info.message || '';
					if (info.ok && info.has_update) {
						notesBox.appendChild(E('div', { style: 'padding:10px 12px;border-radius:8px;background:#f0fdf4;border:1px solid #bbf7d0;font-size:12px;' }, [
							E('div', { style: 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:6px;' }, [
								E('strong', {}, '发现新版本：' + (info.release_title || ('v' + info.latest_version))),
								E('button', {
									type: 'button',
									class: 'btn cbi-button cbi-button-apply',
									click: function() {
										if (!confirm('确认下载并升级到 v' + info.latest_version + '？升级过程约 5 秒，完成后刷新页面即可。')) return;
										updStatusEl.textContent = '正在多源拉取并校验 .ipk 安装包，请稍候…';
										callDoSelfUpdate(info.download_url || '', false).then(function(r) {
											ui.addNotification(null, E('p', r.message || ''), r.ok ? 'info' : 'error');
											updStatusEl.textContent = r.message || '';
										});
									}
								}, '立即一键升级到 v' + info.latest_version)
							]),
							info.release_notes ? E('pre', { style: 'margin:0;white-space:pre-wrap;font-size:11.5px;max-height:140px;overflow:auto;color:inherit;opacity:0.85;' }, info.release_notes) : ''
						]));
					}
				};
				if (self._updateInfo) paintUpdateInfo(self._updateInfo);
				var modeSel = E('select', {
					class: 'cbi-input-select',
					style: 'width:225px;',
					change: function() {
						var en = modeSel.value === 'auto';
						callSetAutoUpdate(en, 4).then(function(r) {
							ui.addNotification(null, E('p', r.message || ''), r.ok ? 'info' : 'error');
							updStatusEl.textContent = r.message || '';
						});
					}
				}, [
					E('option', { value: 'manual', selected: !autoUpdOn ? '' : null }, '手动更新（推荐，按需点击）'),
					E('option', { value: 'auto', selected: autoUpdOn ? '' : null }, '自动更新（每天 04:50 静默升级）')
				]);
				return E('div', { style: 'margin-bottom:14px;padding-bottom:12px;border-bottom:1px solid #e2e8f0;' }, [
					E('div', { style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;' }, [
						E('span', { style: 'font-size:12.5px;color:#64748b;' }, '更新方式：'),
						modeSel,
						E('button', {
							type: 'button',
							class: 'btn cbi-button cbi-button-action',
							click: function() {
								updStatusEl.textContent = '正在连接 GitHub 检测最新版本…';
								callCheckUpdate().then(function(r) {
									paintUpdateInfo(r);
									ui.addNotification(null, E('p', r.message || ''), r.ok ? 'info' : 'warning');
								});
							}
						}, '检查新版本')
					]),
					updStatusEl,
					notesBox
				]);
			})(),
			E('h4', { style: 'margin:0 0 12px 0;font-size:15px;' }, '长期自动化更新与性能/识别策略'),
			E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:12px;font-size:13px;margin-bottom:14px;' }, [
				E('div', {}, ['性能档位：', selPerf, perfInfo.arch ? E('span', { style: 'font-size:11.5px;color:#64748b;margin-left:6px;' }, '(' + perfInfo.arch + ' · ' + (perfInfo.mem_mb || '?') + 'MB → ' + (perfInfo.profile || 'high') + ')') : '']),
				E('label', { style: 'display:flex;align-items:center;gap:8px;' }, [chkOnline, '启用定期在线更新上游特征库']),
				E('div', {}, ['在线更新频率：', selSched]),
				E('div', {}, ['执行时段：', selHour]),
				E('label', { style: 'display:flex;align-items:center;gap:8px;' }, [chkAutoLearn, '启用本地多轨持续自学习 (专属IP + L7 + CNAME)']),
				E('div', {}, ['本地自学习间隔：', selLearnIv]),
				E('label', { style: 'display:flex;align-items:center;gap:8px;' }, [chkNoDom, '严格零域名模式 (仅用特征与流量特性)']),
				E('label', { style: 'display:flex;align-items:center;gap:8px;' }, [chkBt, '启用 P2P / RTC / 同簇对端关联'])
			]),
			E('button', {
				class: 'btn cbi-button cbi-button-apply',
				click: function() {
					callSaveCfg(
						chkNoDom.checked, chkBt.checked, selPerf.value, chkOnline.checked, selSched.value,
						parseInt(selHour.value, 10) || 4, chkAutoLearn.checked, parseInt(selLearnIv.value, 10) || 10,
						cfg.keep_snapshots || 10,
						cfg.upload_rate_kb || 50, cfg.download_rate_kb || 400, cfg.video_rate_kb || 120,
						cfg.chat_rate_kb || 8, cfg.call_min_rate_kb || 2, cfg.bt_min_bytes_kb || 100
					).then(function(res) {
						ui.addNotification(null, E('p', res.message || '策略已保存'), 'info');
						self.reloadAll();
					});
				}
			}, '保存自动化与性能策略')
		]);

		// 2b. Unidentified Top 15 Flows + 1-Click Classify
		var unkTop = data.unknown_top || [];
		var secUnknown = E('div', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;margin-bottom:14px;' }, [
			E('h4', { style: 'margin:0 0 8px 0;font-size:15px;' }, '当前未识别流量 Top 15（一键归类入库）'),
			unkTop.length ? E('div', { class: 'fw-table-wrap' }, [
				E('table', { class: 'table', style: 'font-size:12.5px;' }, [
					E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, '目标 IP : 端口'),
						E('th', { class: 'th' }, '抓到的 Host / UA'),
						E('th', { class: 'th' }, '流量'),
						E('th', { class: 'th' }, '一键归类')
					])
				].concat(unkTop.map(function(u) {
					var inApp = E('input', { class: 'cbi-input-text', placeholder: '输入应用名 如 某网盘', style: 'width:150px;' });
					return E('tr', { class: 'tr' }, [
						E('td', { class: 'td', style: 'font-family:monospace;' }, u.dst + ':' + u.dport + ' (' + u.proto + ')'),
						E('td', { class: 'td', style: 'max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' }, u.host || u.ua || '纯 IP 直连'),
						E('td', { class: 'td', style: 'font-weight:600;white-space:nowrap;' }, fmtBytes(u.bytes)),
						E('td', { class: 'td', style: 'white-space:nowrap;' }, E('div', { style: 'display:flex;gap:6px;align-items:center;' }, [
							inApp,
							E('button', {
								class: 'btn cbi-button cbi-button-apply',
								style: 'padding:2px 10px;font-size:12px;',
								click: function() {
									if (!inApp.value.trim()) { ui.addNotification(null, E('p', '请先输入归属应用名'), 'warning'); return; }
									callClassifyUnknown(u.dst, u.host || '', inApp.value.trim(), '自定义').then(function(r) {
										ui.addNotification(null, E('p', r.message || ''), r.ok ? 'info' : 'error');
										self.reloadAll();
									});
								}
							}, '归类')
						]))
					]);
				})))
			]) : E('div', { style: 'font-size:12.5px;color:#94a3b8;' }, '当前无显著未识别流量，识别状态极佳！')
		]);

		// 2c. AI Auto-Learning (DeepSeek / OpenAI-compatible, every 24h + manual trigger)
		var aiCardBody = E('div', { style: 'font-size:12.5px;color:#64748b;' }, '正在加载 AI 学习配置…');
		var secAiLearn = E('div', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;margin-bottom:14px;' }, [
			E('div', { style: 'display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:8px;' }, [
				E('h4', { style: 'margin:0;font-size:15px;' }, '🤖 AI 智能学习补全（DeepSeek / OpenAI 兼容 · 每 24 小时自动 + 手动一键）'),
				E('span', { style: 'font-size:11.5px;color:#64748b;' }, '自动研判未识别域名并创建/补全应用特征，API Key 仅存本机')
			]),
			aiCardBody
		]);
		function paintAiCard(ac) {
			ac = ac || {};
			var ast = ac.state || {};
			var chkAiEn = E('input', { type: 'checkbox', checked: ac.enabled ? 'checked' : null });
			var inAiUrl = E('input', { class: 'cbi-input-text', value: ac.api_url || 'https://api.deepseek.com/chat/completions', style: 'width:100%;', placeholder: 'API 地址（默认 DeepSeek）' });
			var inAiModel = E('input', { class: 'cbi-input-text', value: ac.model || 'deepseek-chat', style: 'width:100%;', placeholder: '模型名（如 deepseek-chat）' });
			var inAiKey = E('input', { type: 'password', class: 'cbi-input-text', value: '', style: 'width:100%;', placeholder: ac.has_key ? ('已配置 ' + (ac.api_key_masked || '******') + '（留空则保持不变）') : '请输入 DeepSeek API Key (sk-...)' });
			var selAiHr = E('select', { class: 'cbi-input-select', style: 'width:120px;' },
				Array.from({ length: 24 }, function(_, hr) {
					var o = E('option', { value: String(hr) }, (hr < 10 ? '0' : '') + hr + ':20');
					if (Number(ac.run_hour != null ? ac.run_hour : 3) === hr) o.selected = true;
					return o;
				})
			);
			var aiStatusLine = E('div', { style: 'font-size:12px;line-height:1.65;padding:8px 12px;border-radius:8px;background:#f8fafc;border:1px solid #e2e8f0;margin:10px 0;' }, [
				E('div', {}, [E('strong', {}, 'API Key 状态：'), ac.has_key ? ('已配置 (' + (ac.api_key_masked || '已隐藏') + ')') : '未配置（填入你的 DeepSeek Key 即可启用）']),
				E('div', {}, [E('strong', {}, 'AI 累计补全：'), String(ast.total_ai_apps || 0) + ' 个应用 · ' + String(ast.total_ai_sigs || 0) + ' 条规则']),
				E('div', {}, [E('strong', {}, '最近执行：'), fmtDateTime(ast.last_ts), ' — ', ast.last_msg || '尚未执行'])
			]);
			var btnAiSave = E('button', {
				type: 'button',
				class: 'btn cbi-button cbi-button-apply',
				click: function() {
					btnAiSave.disabled = true;
					callSaveAiCfg(chkAiEn.checked, inAiUrl.value.trim(), inAiModel.value.trim(), inAiKey.value.trim(), parseInt(selAiHr.value, 10) || 3, 30).then(function(r) {
						btnAiSave.disabled = false;
						ui.addNotification(null, E('p', r.message || ''), r.ok ? 'info' : 'error');
						if (r.ai_config) { self._aiCfg = r.ai_config; paintAiCard(r.ai_config); }
					}).catch(function() { btnAiSave.disabled = false; });
				}
			}, '保存 AI 配置');
			var btnAiRun = E('button', {
				type: 'button',
				class: 'btn cbi-button cbi-button-action',
				click: function() {
					btnAiRun.disabled = true;
					btnAiRun.textContent = 'AI 正在分析未识别流量…';
					callRunAiLearn().then(function(r) {
						btnAiRun.disabled = false;
						btnAiRun.textContent = '🤖 立即手动运行 AI 学习';
						ui.addNotification(null, E('p', r.message || ''), r.ok ? 'info' : 'error');
						callGetAiCfg().then(function(nc) { self._aiCfg = nc; paintAiCard(nc); });
						if (r.added_sigs > 0) self.reloadAll();
					}).catch(function() {
						btnAiRun.disabled = false;
						btnAiRun.textContent = '🤖 立即手动运行 AI 学习';
					});
				}
			}, '🤖 立即手动运行 AI 学习');
			aiCardBody.innerHTML = '';
			aiCardBody.appendChild(E('div', {}, [
				E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-bottom:8px;font-size:12.5px;' }, [
					E('label', { style: 'display:flex;align-items:center;gap:8px;' }, [chkAiEn, '启用每 24 小时自动 AI 学习补全']),
					E('div', {}, ['每日执行时间：', selAiHr]),
					E('div', {}, ['API 地址：', inAiUrl]),
					E('div', {}, ['模型：', inAiModel]),
					E('div', {}, ['API Key（仅存本机，不打包）：', inAiKey])
				]),
				aiStatusLine,
				E('div', { style: 'display:flex;gap:10px;flex-wrap:wrap;' }, [btnAiSave, btnAiRun])
			]));
		}
		if (self._aiCfg) paintAiCard(self._aiCfg);
		else callGetAiCfg().then(function(ac) { self._aiCfg = ac; paintAiCard(ac); }).catch(function() { paintAiCard({}); });

		// 3. PCAP Upload Offline Learner Section
		var fileIn = E('input', { type: 'file', accept: '.pcap,.pcapng,.cap,.gz', style: 'max-width:250px;' });
		var pcapAppId = E('input', { class: 'cbi-input-text', placeholder: '可选：归属应用 ID 如 my_app', style: 'width:170px;' });
		var pcapAppName = E('input', { class: 'cbi-input-text', placeholder: '可选：归属应用名称（填了自动入库）', style: 'width:210px;' });
		var pcapOut = E('div', { style: 'margin-top:10px;' });

		var secPcap = E('div', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;margin-bottom:14px;' }, [
			E('h4', { style: 'margin:0 0 8px 0;font-size:15px;' }, '上传抓包文件（PCAP / PCAPNG / CAP / GZ）离线七层特征学习'),
			E('div', { style: 'font-size:12.5px;color:#64748b;margin-bottom:10px;' },
				'自动解包提取 TLS ClientHello JA3 / JA4 指纹、ALPN、HTTP User-Agent、七层协议与专属服务端网段特征；分析后自动清理临时抓包。'),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:10px;align-items:center;' }, [
				fileIn, pcapAppId, pcapAppName,
				E('button', {
					class: 'btn cbi-button cbi-button-action',
					click: function() {
						if (!fileIn.files || !fileIn.files[0]) {
							ui.addNotification(null, E('p', '请先选择抓包文件'), 'warning');
							return;
						}
						var reader = new FileReader();
						reader.onload = function(ev) {
							fs.write('/tmp/flowwall-upload.pcap', ev.target.result).then(function() {
								var aid = pcapAppId.value.trim() || (pcapAppName.value.trim() ? 'pcap_' + Date.now() : '');
								return callLearnPcap(aid, pcapAppName.value.trim(), 'learned');
							}).then(function(res) {
								pcapOut.innerHTML = '';
								pcapOut.appendChild(E('pre', {
									style: 'background:#0f172a;color:#e2e8f0;padding:10px;border-radius:8px;font-size:12px;max-height:220px;overflow:auto;'
								}, JSON.stringify(res, null, 2)));
								ui.addNotification(null, E('p', '抓包解析完成：共 ' + (res.packets || 0) + ' 个数据包'), 'info');
								self.reloadAll();
							});
						};
						reader.readAsArrayBuffer(fileIn.files[0]);
					}
				}, '上传抓包并开始学习')
			]),
			pcapOut
		]);

		// 4. Custom Rename / Domain / Unlimited Multi-Type Signatures Section
		function makeCatSel(defVal) {
			return E('select', { class: 'cbi-input-select', style: 'width:135px;' }, CATEGORIES.map(function(c) {
				var o = E('option', { value: c }, c);
				if (c === defVal) o.selected = true;
				return o;
			}));
		}
		var inOld = E('input', { class: 'cbi-input-text', placeholder: '原应用名（如 阿里服务）', style: 'width:165px;' });
		var inNew = E('input', { class: 'cbi-input-text', placeholder: '合并目标名（如 阿里云）', style: 'width:165px;' });
		var selCatA = makeCatSel('云服务与基础设施');

		var inDom = E('input', { class: 'cbi-input-text', placeholder: '域名后缀（如 example.com）', style: 'width:185px;' });
		var inDomApp = E('input', { class: 'cbi-input-text', placeholder: '归属应用名', style: 'width:150px;' });
		var selCatD = makeCatSel('系统与网络');

		var inId = E('input', { class: 'cbi-input-text', placeholder: '应用 ID（留空自动生成）' });
		var inName = E('input', { class: 'cbi-input-text', placeholder: '输入应用名称 如 小红书 / Steam / 剪映' });
		var inCatId = E('input', { class: 'cbi-input-text', placeholder: '分类 ID（如 custom）', value: 'custom' });
		var inCatName = E('input', { class: 'cbi-input-text', placeholder: '分类显示名（如 社交与资讯）', value: '自定义应用' });
		var lookupBox = E('div', { style: 'margin:8px 0 10px;' });
		var btnLookup = E('button', {
			type: 'button',
			class: 'btn cbi-button cbi-button-action',
			click: function() {
				var q = (inName.value || inId.value || '').trim();
				if (!q) {
					ui.addNotification(null, E('p', '请先在「应用名称」输入要查询的应用名或域名（如 小红书、Steam、bilibili）'), 'warning');
					return;
				}
				btnLookup.disabled = true;
				btnLookup.textContent = '正在联网检索特征…';
				lookupBox.innerHTML = '';
				lookupBox.appendChild(E('div', { style: 'font-size:12.5px;color:#64748b;padding:8px 12px;border-radius:8px;background:#f8fafc;border:1px solid #e2e8f0;' },
					'正在从开源规则库（v2fly/domain-list-community · blackmatrix7）与本机库检索「' + q + '」的特征，请稍候…'));
				callLookupAppSigs(q).then(function(res) {
					btnLookup.disabled = false;
					btnLookup.textContent = '🔍 自动联网获取特征';
					lookupBox.innerHTML = '';
					if (res.suggested_app_id && !inId.value.trim()) inId.value = res.suggested_app_id;
					if (res.suggested_category) inCatName.value = res.suggested_category;
					if (res.signatures_text) {
						inSigs.value = res.signatures_text;
					}
					var previewTags = [].concat(
						(res.exact_domains || []).slice(0, 6).map(function(d) { return ['精确域名', d, '#7c3aed']; }),
						(res.domains || []).slice(0, 12).map(function(d) { return ['后缀域名', d, '#2563eb']; }),
						(res.cidrs || []).slice(0, 6).map(function(c) { return ['IP网段', c, '#059669']; })
					);
					lookupBox.appendChild(E('div', {
						style: 'padding:10px 12px;border-radius:8px;font-size:12.5px;border:1px solid ' + (res.ok ? '#bbf7d0;background:#f0fdf4;' : '#fde68a;background:#fffbeb;')
					}, [
						E('div', { style: 'font-weight:600;margin-bottom:6px;' }, res.message || ''),
						(res.sources && res.sources.length) ? E('div', { style: 'font-size:11.5px;color:#64748b;margin-bottom:6px;' },
							'命中来源：' + res.sources.join('  ·  ') + (res.existing_count ? ('（本机特征库已有 ' + res.existing_count + ' 条）') : '')) : '',
						previewTags.length ? E('div', { style: 'display:flex;flex-wrap:wrap;gap:5px;' }, previewTags.map(function(t) {
							return E('span', {
								style: 'display:inline-flex;align-items:center;gap:4px;padding:2px 7px;border-radius:6px;font-size:11px;font-family:monospace;border:1px solid #cbd5e1;background:#fff;'
							}, [
								E('span', { style: 'color:' + t[2] + ';font-weight:700;' }, t[0]),
								E('span', {}, t[1])
							]);
						}).concat((res.fetched_count || 0) > previewTags.length ? [
							E('span', { style: 'font-size:11px;color:#64748b;padding:2px 4px;' }, '…等共 ' + res.fetched_count + ' 条（已完整回显到下方编辑框，可自由增删）')
						] : [])) : ''
					]));
					ui.addNotification(null, E('p', res.message || ''), res.ok ? 'info' : 'warning');
				}).catch(function(err) {
					btnLookup.disabled = false;
					btnLookup.textContent = '🔍 自动联网获取特征';
					lookupBox.innerHTML = '';
					ui.addNotification(null, E('p', '联网获取特征失败: ' + (err && err.message || err)), 'error');
				});
			}
		}, '🔍 自动联网获取特征');
		var inSigs = E('textarea', {
			class: 'cbi-input-textarea',
			style: 'width:100%;height:130px;font-family:monospace;font-size:12px;',
			placeholder: '支持手动输入或点上方「自动联网获取特征」自动回显（每行一条 type:value）：\ndomain_exact:api.example.com（全匹配最优先）\ndomain:example.com（最长后缀匹配）\ncidr:1.2.3.4/32\nport:tcp/7844\npayload_mixed:|13|BitTorrent protocol\nja3:e7d705a3286e19ea42f587b344ee6865\nuser_agent:MyClient/'
		});
		var chkReplace = E('input', { type: 'checkbox' });

		var aliasKeys = Object.keys(aliases).sort();
		var domKeys = Object.keys(udomains).sort();
		var customApps = ((appsData && appsData.apps) || []).filter(function(a) { return a.is_custom; });

		var secRules = E('div', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;margin-bottom:14px;' }, [
			E('h4', { style: 'margin:0 0 10px 0;font-size:15px;' }, '1. 自定义应用改名 / 合并规则（热生效，更新不覆盖）'),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px;' }, [
				inOld, E('span', {}, '→'), inNew, selCatA,
				E('button', {
					class: 'btn cbi-button cbi-button-add',
					click: function() {
						if (!inOld.value.trim() || !inNew.value.trim()) return;
						aliases[inOld.value.trim()] = [inNew.value.trim(), selCatA.value];
						callSaveUserRules(aliases, udomains).then(function(r) {
							ui.addNotification(null, E('p', r.message || '已保存'), 'info');
							self.reloadAll();
						});
					}
				}, '添加改名规则')
			]),
			aliasKeys.length ? E('table', { class: 'table', style: 'margin-bottom:14px;' }, aliasKeys.map(function(k) {
				return E('tr', { class: 'tr' }, [
					E('td', { class: 'td' }, k),
					E('td', { class: 'td', style: 'font-weight:600;' }, aliases[k][0]),
					E('td', { class: 'td' }, aliases[k][1]),
					E('td', { class: 'td' }, E('button', {
						class: 'btn cbi-button cbi-button-remove',
						click: function() {
							delete aliases[k];
							callSaveUserRules(aliases, udomains).then(function() { self.reloadAll(); });
						}
					}, '删除'))
				]);
			})) : E('div', { style: 'font-size:12.5px;color:#94a3b8;margin-bottom:14px;' }, '暂无自定义改名规则'),

			E('h4', { style: 'margin:10px 0 10px 0;font-size:15px;' }, '2. 自定义域名映射规则（秒级热重载）'),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px;' }, [
				inDom, E('span', {}, '→'), inDomApp, selCatD,
				E('button', {
					class: 'btn cbi-button cbi-button-add',
					click: function() {
						var d = inDom.value.trim().toLowerCase(), a = inDomApp.value.trim();
						if (!d || d.indexOf('.') === -1 || !a) return;
						udomains[d] = [a, selCatD.value];
						callSaveUserRules(aliases, udomains).then(function(r) {
							ui.addNotification(null, E('p', r.message || '已保存'), 'info');
							self.reloadAll();
						});
					}
				}, '添加域名规则')
			]),
			domKeys.length ? E('table', { class: 'table', style: 'margin-bottom:16px;' }, domKeys.map(function(k) {
				return E('tr', { class: 'tr' }, [
					E('td', { class: 'td', style: 'font-family:monospace;' }, k),
					E('td', { class: 'td', style: 'font-weight:600;' }, udomains[k][0]),
					E('td', { class: 'td' }, udomains[k][1]),
					E('td', { class: 'td' }, E('button', {
						class: 'btn cbi-button cbi-button-remove',
						click: function() {
							delete udomains[k];
							callSaveUserRules(aliases, udomains).then(function() { self.reloadAll(); });
						}
					}, '删除'))
				]);
			})) : E('div', { style: 'font-size:12.5px;color:#94a3b8;margin-bottom:16px;' }, '暂无自定义域名规则'),

			E('h4', { style: 'margin:10px 0 10px 0;font-size:15px;' }, '3. 添加应用（手动添加 / 自动联网获取特征并回显，秒级热生效）'),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px;' }, [
				inName, btnLookup
			]),
			E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;margin-bottom:8px;' }, [
				inId, inCatId, inCatName
			]),
			lookupBox,
			inSigs,
			E('div', { style: 'display:flex;gap:12px;align-items:center;margin-top:10px;flex-wrap:wrap;' }, [
				E('label', { style: 'display:flex;align-items:center;gap:6px;font-size:13px;' }, [chkReplace, '覆盖该应用原有特征']),
				E('button', {
					class: 'btn cbi-button cbi-button-apply',
					click: function() {
						var nm = inName.value.trim();
						var aid = inId.value.trim();
						if (!nm && !aid) { ui.addNotification(null, E('p', '请先填写应用名称'), 'warning'); return; }
						callUpsertApp(aid, nm || aid, inCatId.value.trim() || 'custom', inCatName.value.trim() || '自定义应用', inSigs.value, chkReplace.checked).then(function(res) {
							ui.addNotification(null, E('p', res.message || ''), res.ok ? 'info' : 'error');
							if (res.ok) self.reloadAll();
						});
					}
				}, '保存应用并热生效')
			]),
			customApps.length ? E('table', { class: 'table', style: 'margin-top:12px;' }, customApps.map(function(a) {
				return E('tr', { class: 'tr' }, [
					E('td', { class: 'td' }, [appIcon(a.name, 20), ' ', E('strong', { style: 'margin-left:6px;' }, a.name), ' (', a.id, ')']),
					E('td', { class: 'td' }, a.category_name),
					E('td', { class: 'td' }, a.sig_count + ' 条特征'),
					E('td', { class: 'td' }, E('button', {
						class: 'btn cbi-button cbi-button-remove',
						click: function() { callDeleteApp(a.id).then(function() { self.reloadAll(); }); }
					}, '删除'))
				]);
			})) : ''
		]);

		// 5. Historical Snapshots + 6. Persistent Auto-Update Logs
		var secSnapsAndLogs = E('div', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;' }, [
			E('h4', { style: 'margin:0 0 10px 0;font-size:15px;' }, '历史安全快照（共 ' + snaps.length + ' 份）'),
			snaps.length ? E('table', { class: 'table', style: 'margin-bottom:16px;' }, [
				E('tr', { class: 'tr table-titles' }, [
					E('th', { class: 'th' }, '快照版本'),
					E('th', { class: 'th' }, '创建时间'),
					E('th', { class: 'th' }, '大小'),
					E('th', { class: 'th' }, '操作')
				])
			].concat(snaps.slice(0, 8).map(function(s) {
				return E('tr', { class: 'tr' }, [
					E('td', { class: 'td', style: 'font-family:monospace;' }, s.name),
					E('td', { class: 'td' }, s.mtime),
					E('td', { class: 'td' }, s.size_kb + ' KB'),
					E('td', { class: 'td' }, E('button', {
						class: 'btn cbi-button cbi-button-reset',
						click: function() {
							if (!confirm('确认回滚至快照 ' + s.name + ' ？')) return;
							callRollback(s.name).then(function(r) {
								ui.addNotification(null, E('p', r.message || ''), r.ok ? 'info' : 'error');
								self.reloadAll();
							});
						}
					}, '回滚到此版本'))
				]);
			}))) : E('div', { style: 'font-size:12.5px;color:#94a3b8;margin-bottom:16px;' }, '暂无历史快照（执行在线更新或编辑特征时将自动创建快照）'),

			E('h4', { style: 'margin:8px 0 8px 0;font-size:15px;' }, '特征自动化更新日志'),
			E('pre', {
				style: 'max-height:260px;overflow:auto;padding:12px;border-radius:8px;background:#0f172a;color:#e2e8f0;font-size:12px;line-height:1.6;margin:0;'
			}, ((logsData && logsData.lines && logsData.lines.length) ? logsData.lines.join('\n') : '暂无自动化更新日志'))
		]);

		return E('div', {}, [secOverview, secSchedule, secUnknown, secAiLearn, secPcap, secRules, secSnapsAndLogs]);
	},

	// ==================================================================
	// TAB 3: 应用动作与流控（各终端正在用什么APP + 各APP干了什么/时长/流量 + 一键拉黑阻止联网）
	// ==================================================================
	renderPoliciesTab: function(data) {
		var self = this;
		var terminals = data.terminals || [];
		var apps24 = ((data.app_windows && data.app_windows['24h']) || []).slice();
		var fw = (data.firewall && data.firewall.flowwall) || {};
		var blockedList = fw.blocked_apps || [];
		var pols = (fw.policies || []).slice();
		var profs = (data.actions && data.actions.profiles) || [];
		var hits = data.recent_policy_hits || [];

		// Ensure any blocked app that hasn't transferred bytes today still appears in table so user can unblock!
		var seenNames = {};
		apps24.forEach(function(a) { seenNames[a.app] = true; });
		blockedList.forEach(function(entry) {
			var ap = entry.indexOf('|') !== -1 ? entry.split('|')[1] : entry;
			if (ap && !seenNames[ap]) {
				seenNames[ap] = true;
				apps24.unshift({
					app: ap, category: '已拉黑应用', up: 0, down: 0, total: 0, dur_sec: 0,
					actions: [], devices: [], active_now: false, blocked: true
				});
			}
		});

		// 1. Single-Card Terminal Switcher + Neat Responsive App Grid (replaces multi-card wall)
		var curTerm = null;
		if (self.policyTerm && self.policyTerm !== '*') {
			curTerm = terminals.filter(function(t) { return t.ip === self.policyTerm; })[0];
			if (!curTerm) {
				curTerm = { ip: self.policyTerm, name: '暂无数据', apps: [] };
				terminals = terminals.concat(curTerm);
			}
		}

		var termSel = E('select', {
			class: 'cbi-input-select',
			style: 'min-width:210px;max-width:280px;font-weight:600;',
			change: function() {
				self.policyTerm = termSel.value;
				self.rerenderTabs();
			}
		}, [
			E('option', { value: '*', selected: !curTerm ? '' : null }, '全部终端 (' + terminals.length + ' 台)')
		].concat(terminals.map(function(t) {
			var lbl = (t.name && t.name !== t.ip) ? (t.name + ' (' + t.ip + ')') : t.ip;
			var opt = E('option', { value: t.ip }, lbl);
			if (curTerm && curTerm.ip === t.ip) opt.selected = true;
			return opt;
		})));

		// Terminal meta info bar (shown cleanly inside the single card)
		var metaBar;
		if (curTerm) {
			var wf = curTerm.work_fun || {};
			var hasWf = (Number(wf.work_sec || 0) + Number(wf.fun_sec || 0)) > 0;
			metaBar = E('div', { style: 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;padding:8px 12px;margin-bottom:12px;border-radius:8px;background:#f8fafc;border:1px solid #e2e8f0;font-size:12px;' }, [
				E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;' }, [
					E('strong', { style: 'font-size:13.5px;' }, (curTerm.device_icon || '🔌') + ' ' + ((curTerm.name && curTerm.name !== curTerm.ip) ? (curTerm.name + ' · ' + curTerm.ip) : curTerm.ip)),
					curTerm.device_type ? E('span', { style: 'font-size:11px;padding:1px 8px;border-radius:999px;background:#eef2ff;color:#4338ca;' }, curTerm.device_type) : '',
					(curTerm.limit_mbps && curTerm.limit_mbps > 0) ? E('span', { style: 'font-size:11px;font-weight:600;padding:1px 8px;border-radius:999px;background:#fef2f2;color:#b91c1c;' }, '限速 ' + curTerm.limit_mbps + ' Mbps') : '',
					curTerm.mac ? E('span', { style: 'font-family:monospace;color:#64748b;' }, 'MAC: ' + curTerm.mac.toUpperCase() + (curTerm.vendor ? ' (' + curTerm.vendor + ')' : '')) : ''
				]),
				E('div', { style: 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;' }, [
					E('span', { style: 'color:#475569;font-variant-numeric:tabular-nums;' }, '时长 ' + fmtDur(curTerm.dur_sec) + ' · 流量 ' + fmtBytes(curTerm.total)),
					hasWf ? E('span', { style: 'color:#64748b;' }, '办公/工具 ' + wf.work_pct + '% · 娱乐 ' + wf.fun_pct + '%') : '',
					E('button', {
						type: 'button',
						class: 'btn cbi-button',
						style: 'padding:2px 10px;font-size:12px;min-height:0;',
						click: function() {
							var newAlias = prompt('修改设备备注名（留空恢复默认）：', curTerm.name || '');
							if (newAlias === null) return;
							var newType = prompt('设备类型（电脑 / 手机 / 平板 / NAS/服务器 / 路由器/AP / 智能家居）：', curTerm.device_type || '终端设备');
							if (newType === null) return;
							var newLim = prompt('单设备限速 (Mbps，填 0 为不限速)：', String(curTerm.limit_mbps || 0));
							if (newLim === null) return;
							callSaveDeviceOverride(curTerm.mac || curTerm.ip, curTerm.ip, newAlias.trim(), newType.trim(), parseFloat(newLim) || 0).then(function(r) {
								ui.addNotification(null, E('p', r.message || '已保存'), r.ok ? 'info' : 'error');
								self.reloadAll();
							});
						}
					}, '备注 / 限速')
				])
			]);
		} else {
			var totAllBytes = terminals.reduce(function(s, t) { return s + Number(t.total || 0); }, 0);
			metaBar = E('div', { style: 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;padding:8px 12px;margin-bottom:12px;border-radius:8px;background:#f8fafc;border:1px solid #e2e8f0;font-size:12px;color:#64748b;' }, [
				E('span', {}, '当前展示全网 ' + terminals.length + ' 台在线终端聚合应用 · 下拉选择单台终端可查看 MAC、办公/娱乐占比与设置单机备注/限速'),
				E('span', { style: 'font-variant-numeric:tabular-nums;font-weight:600;color:#0f172a;' }, '全网终端总流量 ' + fmtBytes(totAllBytes))
			]);
		}

		// Build uniform grid items for either the selected terminal or all terminals aggregated
		var scopedApps = curTerm ? terminalApps(curTerm, curTerm.apps) : apps24;
		if (curTerm) {
			var seenScoped = new Set(scopedApps.map(function(a) { return a.app; }));
			blockedList.forEach(function(entry) {
				var pos = entry.indexOf('|');
				if (pos >= 0 && entry.slice(0, pos) !== curTerm.ip) return;
				var name = entry.slice(pos + 1);
				if (!name || seenScoped.has(name)) return;
				seenScoped.add(name);
				scopedApps.push({ app: name, category: '已拉黑应用', blocked: true, active_now: false,
					total: 0, up: 0, down: 0, dur_sec: 0, devices: [curTerm.name || curTerm.ip] });
			});
		}
		var gridApps = curTerm ? scopedApps.slice().sort(function(a, b) {
			return Number(!!b.active_now) - Number(!!a.active_now);
		}).slice(0, 24).map(function(a) {
			return {
				app: a.app,
				action: a.action || '网页/API',
				dur_sec: a.dur_sec || 0,
				bytes: (a.up || 0) + (a.down || 0),
				active_now: !!a.active_now,
				blocked: !!a.blocked,
				targetIp: curTerm.ip,
				subInfo: ''
			};
		}) : apps24.slice(0, 24).map(function(a) {
			var act0 = (a.actions && a.actions.length) ? a.actions[0][0] : '网页/API';
			var devs = (a.devices || []).slice(0, 3).join(' · ');
			return {
				app: a.app,
				action: act0,
				dur_sec: a.dur_sec || 0,
				bytes: a.total || ((a.up || 0) + (a.down || 0)),
				active_now: !!a.active_now,
				blocked: !!a.blocked,
				targetIp: '*',
				subInfo: devs
			};
		});

		var appGrid = gridApps.length ? E('div', {
			style: 'display:grid;grid-template-columns:repeat(auto-fill, minmax(265px, 1fr));gap:10px;'
		}, gridApps.map(function(a) {
			var col = ACT_COLORS[a.action] || '#64748b';
			return E('div', {
				style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;padding:9px 11px;border-radius:10px;border:1px solid ' +
					(a.blocked ? '#fecaca;background:#fef2f2;' : (a.active_now ? '#bbf7d0;background:#f0fdf4;' : '#e2e8f0;background:#f8fafc;'))
			}, [
				E('div', { style: 'display:flex;align-items:center;gap:8px;min-width:0;flex:1;' }, [
					appIcon(a.app, 24),
					E('div', { style: 'min-width:0;flex:1;' }, [
						E('div', { style: 'display:flex;align-items:center;gap:6px;' }, [
							E('strong', { style: 'font-size:13px;color:#0f172a;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;' }, a.app),
							E('span', { style: 'flex:0 0 auto;padding:1px 6px;border-radius:999px;font-size:10px;color:#fff;background:' + col + ';white-space:nowrap;' }, a.action)
						]),
						E('div', { style: 'font-size:11px;color:#64748b;margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-variant-numeric:tabular-nums;' },
							fmtDur(a.dur_sec) + ' · ' + fmtBytes(a.bytes) + (a.subInfo ? (' · ' + a.subInfo) : ''))
					])
				]),
				E('button', {
					type: 'button',
					title: a.blocked ? '点击恢复联网' : (a.targetIp === '*' ? '全网禁止此应用联网' : ('禁止 ' + a.targetIp + ' 访问此应用')),
					style: 'flex:0 0 auto;border:none;border-radius:6px;padding:4px 10px;cursor:pointer;font-size:11.5px;font-weight:600;white-space:nowrap;' +
						(a.blocked ? 'background:#16a34a;color:#fff;' : 'background:#fee2e2;color:#b91c1c;'),
					click: function() {
						callToggleBlockApp(a.app, a.targetIp, !a.blocked).then(function(r) {
							ui.addNotification(null, E('p', r.message || ''), 'info');
							self.reloadAll();
						});
					}
				}, a.blocked ? '恢复' : '禁网')
			]);
		})) : E('div', { style: 'color:#94a3b8;font-size:13px;padding:8px 0;' }, '当前无活跃外网应用');

		// Instant All-Database App Search & 1-Click Block (searches ALL 2,670+ apps in sigdb!)
		var blockedLookup = {};
		blockedList.forEach(function(entry) {
			blockedLookup[entry] = true;
			if (entry.indexOf('|') === -1) blockedLookup['*|' + entry] = true;
		});
		var targetScopeIp = curTerm ? curTerm.ip : '*';
		var isBlockedForTarget = function(apName) {
			if (targetScopeIp === '*') return !!(blockedLookup[apName] || blockedLookup['*|' + apName]);
			return !!(blockedLookup[targetScopeIp + '|' + apName] || blockedLookup[apName] || blockedLookup['*|' + apName]);
		};

		var catResultBox = E('div', { style: 'margin-bottom:12px;' });
		var renderCatalogMatches = function(q) {
			catResultBox.innerHTML = '';
			var kw = (q || '').trim().toLowerCase();
			if (!kw) return;
			var pool = self.appCatalog || [];
			if (!pool.length) {
				self._ensureTabData('policies');
				catResultBox.appendChild(E('div', { style: 'font-size:12px;color:#64748b;padding:6px 2px;' }, '正在加载全库应用目录…'));
				return;
			}
			var hits = [];
			for (var i = 0; i < pool.length && hits.length < 18; i++) {
				var nm = String(pool[i][0] || '');
				var ct = String(pool[i][1] || '');
				if (nm.toLowerCase().indexOf(kw) !== -1 || ct.toLowerCase().indexOf(kw) !== -1) {
					hits.push([nm, ct]);
				}
			}
			if (!hits.length) {
				catResultBox.appendChild(E('div', { style: 'font-size:12px;color:#94a3b8;padding:6px 2px;' }, '未在特征库中找到包含“' + q.trim() + '”的应用'));
				return;
			}
			catResultBox.appendChild(E('div', { style: 'font-size:12px;color:#64748b;margin-bottom:6px;' },
				'全库匹配到 ' + hits.length + ' 个应用（管控对象：' + (curTerm ? (curTerm.name + ' · ' + curTerm.ip) : '全部终端') + '）：'));
			catResultBox.appendChild(E('div', {
				style: 'display:grid;grid-template-columns:repeat(auto-fill, minmax(240px, 1fr));gap:8px;padding:10px;border-radius:10px;background:#f8fafc;border:1px solid #e2e8f0;'
			}, hits.map(function(h) {
				var ap = h[0], ct = h[1];
				var blk = isBlockedForTarget(ap);
				return E('div', {
					style: 'display:flex;align-items:center;justify-content:space-between;gap:8px;padding:7px 10px;border-radius:8px;border:1px solid ' +
						(blk ? '#fecaca;background:#fef2f2;' : '#e2e8f0;background:#fff;')
				}, [
					E('div', { style: 'display:flex;align-items:center;gap:7px;min-width:0;flex:1;' }, [
						appIcon(ap, 20),
						E('div', { style: 'min-width:0;flex:1;' }, [
							E('div', { style: 'font-size:12.5px;font-weight:600;color:#0f172a;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;' }, ap),
							E('div', { style: 'font-size:10.5px;color:#64748b;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;' }, ct || '应用')
						])
					]),
					E('button', {
						type: 'button',
						style: 'flex:0 0 auto;border:none;border-radius:6px;padding:3px 9px;cursor:pointer;font-size:11px;font-weight:600;white-space:nowrap;' +
							(blk ? 'background:#16a34a;color:#fff;' : 'background:#fee2e2;color:#b91c1c;'),
						click: function() {
							callToggleBlockApp(ap, targetScopeIp, !blk).then(function(r) {
								ui.addNotification(null, E('p', r.message || ''), 'info');
								self.reloadAll();
							});
						}
					}, blk ? '恢复' : '禁网')
				]);
			})));
		};

		self._catalogMatches = renderCatalogMatches;
		var catSearchIn = E('input', {
			class: 'cbi-input-text',
			placeholder: '搜索全库应用一键管控（如 抖音 / 王者 / WorkBuddy）…',
			value: self.catalogSearch || '',
			style: 'width:290px;max-width:100%;',
			input: function() {
				self.catalogSearch = catSearchIn.value;
				renderCatalogMatches(self.catalogSearch);
			}
		});
		if (self.catalogSearch) renderCatalogMatches(self.catalogSearch);

		var secTerminals = E('div', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;margin-bottom:14px;' }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;flex-wrap:wrap;gap:10px;' }, [
				E('h4', { style: 'margin:0;font-size:15px;' }, '终端应用监控与全库一键管控'),
				E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;' }, [
					catSearchIn,
					E('span', { style: 'font-size:12.5px;color:#64748b;' }, '终端范围：'),
					termSel
				])
			]),
			catResultBox,
			metaBar,
			appGrid
		]);

		// 2. All APPs Action / Duration / Traffic / 1-Click Internet Block Table
		// 单终端筛选仅使用本机记录，避免同名应用继承其他设备的活动或动作。
		var filteredApps = scopedApps;
		if (self.policyFilter === 'active') {
			filteredApps = filteredApps.filter(function(a) { return a.active_now; });
		} else if (self.policyFilter === 'blocked') {
			filteredApps = filteredApps.filter(function(a) { return a.blocked; });
		}
		var composing = false;
		var secAppsTable;
		function applyPolicySearch() {
			if (!secAppsTable) return;
			var kw = searchIn.value.trim().toLowerCase();
			var count = 0;
			secAppsTable.querySelectorAll('tr[data-fw-app-search]').forEach(function(row) {
				var match = !kw || row.getAttribute('data-fw-app-search').indexOf(kw) !== -1;
				row.style.display = match ? '' : 'none';
				if (match) count++;
			});
			var empty = secAppsTable.querySelector('[data-fw-search-empty]');
			if (empty) empty.style.display = count ? 'none' : '';
		}
		var searchIn = E('input', {
			class: 'cbi-input-text', placeholder: '搜索应用名或分类…',
			value: self.policySearch, style: 'width:200px;',
			compositionstart: function() { composing = true; },
			compositionend: function() { composing = false; self.policySearch = searchIn.value; applyPolicySearch(); },
			input: function(ev) {
				self.policySearch = searchIn.value;
				if (!composing && !ev.isComposing) applyPolicySearch();
			}
		});

		var filterBtns = [['all', '全部应用'], ['active', '正在活跃'], ['blocked', '已拉黑禁网']].map(function(f) {
			var on = self.policyFilter === f[0];
			return E('button', {
				class: 'btn ' + (on ? 'cbi-button-apply' : 'cbi-button-neutral'),
				click: function() { self.policyFilter = f[0]; self.rerenderTabs(); }
			}, f[1]);
		});

		secAppsTable = E('div', { class: 'fw-table-wrap', style: 'background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;margin-bottom:14px;' }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;' }, [
				E('h4', { style: 'margin:0;font-size:15px;' },
					'应用行为、时长、流量与一键拉黑管控' + (self.policyTerm !== '*' ? '（终端 ' + self.policyTerm + '）' : '（全网 24 小时）')),
				E('div', { style: 'display:flex;gap:8px;align-items:center;flex-wrap:wrap;' }, filterBtns.concat([searchIn]))
			]),
			filteredApps.length ? E('table', { class: 'table' }, [
				E('tr', { class: 'tr table-titles' }, [
					E('th', { class: 'th' }, '应用'),
					E('th', { class: 'th' }, '应用干了什么（动作拆解）'),
					E('th', { class: 'th' }, '使用终端'),
					E('th', { class: 'th' }, '使用时长'),
					E('th', { class: 'th' }, '消耗流量 (总计 / ↑↓)'),
					E('th', { class: 'th' }, '互联网访问控制')
				])
			].concat(filteredApps.map(function(a) {
				var actPills = (a.actions || []).map(function(it) {
					var col = ACT_COLORS[it[0]] || '#64748b';
					return E('span', {
						style: 'display:inline-block;margin:2px 5px 2px 0;padding:2px 8px;border-radius:999px;font-size:11.5px;color:#fff;background:' + col + ';'
					}, it[0] + ' ' + it[1] + '%');
				});
				if (!actPills.length && a.action) actPills.push(E('span', {}, a.action));
				var targetScope = self.policyTerm !== '*' ? self.policyTerm : '*';

				return E('tr', { class: 'tr', 'data-fw-app-search': (String(a.app || '') + ' ' + String(a.category || '')).toLowerCase() }, [
					E('td', { class: 'td' }, E('div', { style: 'display:flex;align-items:center;gap:9px;' }, [
						appIcon(a.app, 26),
						E('div', {}, [
							E('div', { style: 'font-weight:700;color:#0f172a;display:flex;align-items:center;gap:6px;' }, [
								a.app,
								a.active_now ? E('span', { style: 'width:7px;height:7px;border-radius:50%;background:#16a34a;display:inline-block;', title: '当前正在活跃传输' }) : ''
							]),
							E('div', { style: 'font-size:11.5px;color:#64748b;' }, a.category || '其他')
						])
					])),
					E('td', { class: 'td' }, actPills.length ? actPills : E('span', { style: 'color:#94a3b8;font-size:12px;' }, '—')),
					E('td', { class: 'td', style: 'font-size:12.5px;color:#334155;' }, (a.devices || []).join('、') || (self.policyTerm !== '*' ? self.policyTerm : '—')),
					E('td', { class: 'td', style: 'font-weight:600;font-variant-numeric:tabular-nums;white-space:nowrap;' }, fmtDur(a.dur_sec)),
					E('td', { class: 'td', style: 'font-variant-numeric:tabular-nums;white-space:nowrap;' }, [
						E('div', { style: 'font-weight:700;color:#0f172a;' }, fmtBytes(a.total)),
						E('div', { style: 'font-size:11.5px;color:#64748b;' }, '↑' + fmtBytes(a.up) + ' · ↓' + fmtBytes(a.down))
					]),
					E('td', { class: 'td', style: 'white-space:nowrap;' }, a.blocked ? E('button', {
						class: 'btn cbi-button cbi-button-apply',
						style: 'background:#16a34a;border-color:#15803d;color:#fff;',
						click: function() {
							callToggleBlockApp(a.app, targetScope, false).then(function(r) {
								ui.addNotification(null, E('p', r.message || ''), 'info');
								self.reloadAll();
							});
						}
					}, '已阻止联网 · 点击恢复') : E('button', {
						class: 'btn cbi-button cbi-button-remove',
						click: function() {
							callToggleBlockApp(a.app, targetScope, true).then(function(r) {
								ui.addNotification(null, E('p', r.message || ''), 'info');
								self.reloadAll();
							});
						}
					}, '拉黑阻止联网'))
				]);
			}))) : '',
			E('div', { 'data-fw-search-empty': '1', style: 'display:none;color:#94a3b8;font-size:13px;padding:12px 0;' }, '没有匹配的应用记录')
		]);
		applyPolicySearch();

		// 3. Advanced Time / Action Rule Builder + Live 5-Tuple Profiles & Hit Audit
		var pName = E('input', { class: 'cbi-input-text', placeholder: '策略名 如 夜间禁P2P上传' });
		var pSrc = E('input', { class: 'cbi-input-text', placeholder: '终端IP (*=全网)', value: '*' });
		var pApp = E('input', { class: 'cbi-input-text', placeholder: '应用名 如 BitTorrent / Motrix', value: 'BitTorrent / Motrix' });
		var pAct = E('input', { class: 'cbi-input-text', placeholder: '指定动作 (* 或 上传/做种)', value: '上传/做种' });
		var pTime = E('input', { class: 'cbi-input-text', placeholder: '时段 如 23:00-07:00' });

		var secAdvanced = E('details', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:14px 18px;' }, [
			E('summary', { style: 'cursor:pointer;font-weight:700;font-size:14px;color:#0f172a;' },
				'高级按动作 / 时间段精细流控策略 & 五元组实时画像（当前高级策略 ' + pols.length + ' 条 · 阻断审计 ' + hits.length + ' 条）'),
			E('div', { style: 'margin-top:12px;' }, [
				E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:10px;' }, [
					pName, pSrc, pApp, pAct, pTime
				]),
				E('button', {
					class: 'btn cbi-button cbi-button-apply',
					click: function() {
						pols.push({
							enabled: true, name: pName.value || '精细流控策略',
							src_ip: pSrc.value || '*', app: pApp.value || '*',
							action: pAct.value || '*', weekdays: '*', time_range: pTime.value || ''
						});
						callSavePolicies(true, pols, fw.whitelist || []).then(function(r) {
							ui.addNotification(null, E('p', r.message || ''), 'info');
							self.reloadAll();
						});
					}
				}, '添加精细动作策略'),
				pols.length ? E('table', { class: 'table', style: 'margin-top:10px;' }, pols.map(function(p, idx) {
					return E('tr', { class: 'tr' }, [
						E('td', { class: 'td', style: 'font-weight:600;' }, p.name),
						E('td', { class: 'td' }, p.src_ip + ' → ' + p.app + ' [' + p.action + ']'),
						E('td', { class: 'td' }, p.time_range || '全天'),
						E('td', { class: 'td' }, E('button', {
							class: 'btn cbi-button cbi-button-remove',
							click: function() {
								pols.splice(idx, 1);
								callSavePolicies(true, pols, fw.whitelist || []).then(function() { self.reloadAll(); });
							}
						}, '删除'))
					]);
				})) : '',
				profs.length ? E('div', { style: 'margin-top:14px;overflow-x:auto;' }, [
					E('h5', { style: 'margin:0 0 8px 0;font-size:13.5px;' }, '实时活跃五元组均包长 + 时序特征画像（Top 15）'),
					E('table', { class: 'table' }, [
						E('tr', { class: 'tr table-titles' }, [
							E('th', { class: 'th' }, '应用'),
							E('th', { class: 'th' }, '终端 → 目标'),
							E('th', { class: 'th' }, '判定动作'),
							E('th', { class: 'th' }, '均包长 ↑/↓'),
							E('th', { class: 'th' }, '对称度'),
							E('th', { class: 'th' }, '累计 ↑/↓')
						])
					].concat(profs.slice(0, 15).map(function(p) {
						return E('tr', { class: 'tr' }, [
							E('td', { class: 'td', style: 'font-weight:600;' }, [appIcon(p.app, 18), ' ', p.app]),
							E('td', { class: 'td', style: 'font-family:monospace;font-size:12px;' }, p.src + ' → ' + p.dst + ':' + p.dport + ' (' + p.proto + ')'),
							E('td', { class: 'td' }, p.action),
							E('td', { class: 'td', style: 'font-size:12px;' }, p.avg_pkt_u + 'B / ' + p.avg_pkt_d + 'B'),
							E('td', { class: 'td' }, Number(p.sym).toFixed(2)),
							E('td', { class: 'td', style: 'font-size:12px;' }, fmtBytes(p.tu) + ' / ' + fmtBytes(p.td))
						]);
					})))
				]) : ''
			])
		]);

		return E('div', {}, [secTerminals, secAppsTable, secAdvanced]);
	},

	// ==================================================================
	// Helper: Render Homepage-`安全监控`-style Panel for Gately or banIP
	// ==================================================================
	renderSecMonitorPanel: function(opts) {
		var self = this;
		var p = opts.panel || {};
		var cnt = p.cnt || {};
		var bars = p.bars || Array(24).fill(0);
		var topIps = p.top_ips || [];
		var topPorts = p.top_ports || [];
		var recent = (p.recent && p.recent[opts.logMode]) || (p.recent && p.recent.all) || [];
		var detailTop = p.detail_top || {};
		var days = Number(this.secDays || 1);
		var periodTxt = days === 1 ? '近 24 小时' : ('近 ' + days + ' 天');

		function doQuickBan(ipStr, reason) {
			callBanIp(ipStr, reason).then(function(r) {
				ui.addNotification(null, E('p', r.message || ''), r.ok ? 'info' : 'error');
				self.reloadAll();
			});
		}

		// 4 Pastel KPI Cards matching router homepage `安全监控` screenshot!
		// opts.cards: [[key, label, bgColor, borderColor, numColor], ...]
		var cardsRow = E('div', {
			class: 'fw-sec-cards'
		}, opts.cards.map(function(c) {
			var val = Number(cnt[c[0]] || 0);
			return E('div', {
				style: 'background:' + c[2] + ';border:1px solid ' + c[3] + ';border-radius:12px;padding:13px 16px;cursor:pointer;position:relative;transition:transform .15s;',
				title: '点击查看 ' + c[1] + ' 明细',
				click: function() {
					openSecDetailModal(
						opts.engineName + ' · ' + c[1],
						periodTxt,
						detailTop[c[0]] || [],
						(p.recent && p.recent[c[0]]) || [],
						doQuickBan
					);
				}
			}, [
				E('div', { style: 'display:flex;justify-content:space-between;align-items:center;font-size:13px;color:#334155;margin-bottom:6px;' }, [
					E('span', { style: 'font-weight:500;' }, c[1]),
					E('span', { style: 'font-size:11.5px;color:#64748b;' }, '明细 ↗')
				]),
				E('div', { style: 'font-size:26px;font-weight:800;color:' + c[4] + ';font-variant-numeric:tabular-nums;line-height:1.15;' }, val.toLocaleString())
			]);
		}));

		// 3-Column Grid: Hourly Trend Bars | Source IP · Count | Target Port · Count
		var peak = Math.max.apply(null, [1].concat(bars));
		var startTs = (p.ts || Math.floor(Date.now() / 1000)) - days * 86400;
		var trendCol = E('div', { style: 'flex:1.3 1 280px;' }, [
			E('div', { style: 'font-weight:700;font-size:13px;color:#0f172a;margin-bottom:10px;' }, '拦截趋势 · 每 ' + days + ' 小时'),
			E('div', {
				style: 'height:96px;display:flex;align-items:flex-end;gap:4px;padding:6px 4px 0;border-bottom:1px solid #e2e8f0;'
			}, bars.map(function(n, idx) {
				var hPct = n > 0 ? Math.max(8, Math.round((n / peak) * 100)) : 3;
				var slotTime = fmtStamp(startTs + idx * days * 3600);
				return E('div', {
					title: slotTime + ' 起 · ' + n + ' 次',
					style: 'flex:1;height:' + hPct + '%;background:' + (n > 0 ? opts.barColor : '#e2e8f0') + ';border-radius:4px 4px 0 0;min-width:5px;transition:height .25s;'
				});
			}))
		]);

		function makeRankCol(heading, rows, isIp) {
			return E('div', { style: 'flex:1 1 230px;' }, [
				E('div', { style: 'font-weight:700;font-size:13px;color:#0f172a;margin-bottom:8px;' }, heading),
				rows.length ? E('div', { style: 'display:flex;flex-direction:column;gap:6px;' }, rows.slice(0, 6).map(function(r) {
					var leftTxt = isIp ? (r[0] + ' · ' + (r[1] || '未知')) : r[0];
					var cntVal = isIp ? r[2] : r[1];
					return E('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:12.5px;' }, [
						E('span', {
							style: 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#334155;' + (isIp ? 'cursor:pointer;' : ''),
							title: leftTxt,
							click: isIp ? function() {
								if (navigator.clipboard) navigator.clipboard.writeText(r[0]);
								ui.addNotification(null, E('p', '已复制 IP: ' + r[0]), 'info');
							} : null
						}, leftTxt),
						E('strong', { style: 'color:#0f172a;font-variant-numeric:tabular-nums;' }, Number(cntVal || 0).toLocaleString())
					]);
				})) : E('div', { style: 'font-size:12.5px;color:#94a3b8;' }, '此时段暂无记录')
			]);
		}

		// Mode filter pills + scrollable attack event table
		var modeTabs = E('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;margin:14px 0 10px;' },
			opts.modes.map(function(m) {
				var on = opts.logMode === m[0];
				return E('button', {
					class: 'btn ' + (on ? 'cbi-button-apply' : 'cbi-button-neutral'),
					style: 'padding:3px 11px;font-size:12px;',
					click: function() { opts.onModeChange(m[0]); }
				}, m[1]);
			})
		);

		var logBox = E('div', { class: 'fw-table-wrap', style: 'max-height:260px;overflow:auto;border:1px solid #e2e8f0;border-radius:8px;' }, [
			recent.length ? E('table', { class: 'table', style: 'margin:0;font-size:12.5px;' }, [
				E('tr', { class: 'tr table-titles' }, [
					E('th', { class: 'th' }, '时间'),
					E('th', { class: 'th' }, '来源 IP'),
					E('th', { class: 'th' }, '归属地区'),
					E('th', { class: 'th' }, '协议 / 端口'),
					E('th', { class: 'th' }, '攻击 / 拦截事件'),
					E('th', { class: 'th' }, '操作')
				])
			].concat(recent.slice(0, 60).map(function(r) {
				return E('tr', { class: 'tr' }, [
					E('td', { class: 'td', style: 'white-space:nowrap;font-variant-numeric:tabular-nums;' }, fmtStamp(r[0])),
					E('td', { class: 'td', style: 'font-family:monospace;font-weight:600;color:#1e293b;' }, r[2]),
					E('td', { class: 'td' }, r[3] || '未知'),
					E('td', { class: 'td', style: 'font-family:monospace;' }, r[4] || '-'),
					E('td', { class: 'td' }, r[5] || '-'),
					E('td', { class: 'td' }, (r[1] !== 'k4' || opts.engineKey === 'gately') ? E('button', {
						class: 'btn cbi-button cbi-button-remove',
						style: 'padding:1px 8px;font-size:11.5px;',
						click: function() { doQuickBan(r[2], opts.engineName + '日志封禁'); }
					}, '拉黑') : '')
				]);
			}))) : E('div', { style: 'padding:16px;text-align:center;color:#94a3b8;font-size:12.5px;' }, '此时段暂无攻击或拦截记录')
		]);

		return E('div', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:18px 20px;margin-bottom:16px;' }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px;' }, [
				E('div', { style: 'display:flex;align-items:center;gap:8px;' }, [
					E('strong', { style: 'font-size:16px;color:#0f172a;' }, opts.title),
					opts.subtitle ? E('span', { style: 'font-size:12px;color:#64748b;' }, opts.subtitle) : ''
				]),
				E('span', { style: 'font-size:12.5px;font-weight:600;color:' + (p.active ? '#059669' : '#d97706') + ';' },
					(p.active ? '● ' + opts.engineName + ' 运行中' : '● 未检测到活跃规则') + ' · ' + fmtStamp(p.ts).slice(-8))
			]),
			cardsRow,
			E('div', { class: 'fw-sec-tri' }, [
				trendCol,
				makeRankCol('来源 IP · 拦截次数', topIps, true),
				makeRankCol('目标端口 · 次数', topPorts, false)
			]),
			modeTabs,
			logBox
		]);
	},

	// ==================================================================
	// TAB 4: 防火墙（Gately 与 banIP 攻击日志分别独立呈现，路由器首页「安全监控」同款样式）
	// ==================================================================
	renderFirewallTab: function(data, secData) {
		var self = this;
		var sec = secData || {};
		var fwAll = data.firewall || {};
		var fw = fwAll.flowwall || {};

		var daySel = E('select', {
			class: 'cbi-input-select',
			style: 'width:130px;',
			change: function() {
				self.secDays = parseInt(daySel.value, 10) || 1;
				callSecurityLogs(self.secDays).then(function(res) {
					self.secData = res || {};
					self.rerenderTabs();
				});
			}
		}, [[1, '近 24 小时'], [7, '近 7 天'], [30, '近 30 天']].map(function(d) {
			var o = E('option', { value: String(d[0]) }, d[1]);
			if (Number(self.secDays) === d[0]) o.selected = true;
			return o;
		}));

		var headerBar = E('div', {
			style: 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:10px 16px;margin-bottom:14px;'
		}, [
			E('div', { style: 'font-weight:700;font-size:14px;color:#0f172a;' },
				'双防线独立安全监控（Gately 入侵蜜罐/WAF 与 banIP 威胁情报分别统计展示 · 点击任意统计卡片可展开明细）'),
			E('div', { style: 'display:flex;align-items:center;gap:8px;' }, [
				E('span', { style: 'font-size:12.5px;color:#64748b;' }, '统计时间范围：'),
				daySel
			])
		]);

		var gatelyPanel = this.renderSecMonitorPanel({
			engineKey: 'gately',
			engineName: 'Gately',
			title: 'Gately 入侵防护 & 蜜罐诱饵监控',
			subtitle: '（实时解析 /etc/gately/timeline 与 Guard 封禁库）',
			panel: sec.gately || {},
			barColor: '#8b5cf6',
			logMode: this.gatelyLogMode,
			onModeChange: function(m) { self.gatelyLogMode = m; self.rerenderTabs(); },
			cards: [
				['k1', '蜜罐诱饵捕获', '#fff1f2', '#fecdd3', '#e11d48'],
				['k2', 'Gately 网络拦截', '#fffbeb', '#fde68a', '#d97706'],
				['k3', 'Guard 封禁恶意 IP', '#faf5ff', '#e9d5ff', '#9333ea'],
				['k4', 'WAF / 暴破告警', '#ecfdf5', '#a7f3d0', '#059669']
			],
			modes: [
				['all', '全部攻击事件'],
				['k1', '诱饵端口捕获'],
				['k3', '封禁记录'],
				['k4', 'WAF / 扫描告警']
			]
		});

		var banipPanel = this.renderSecMonitorPanel({
			engineKey: 'banip',
			engineName: 'banIP',
			title: 'banIP 威胁情报 & SSH 登录监控',
			subtitle: '（活跃规则集 ' + ((sec.banip && sec.banip.sets) || 0) + ' 个）',
			panel: sec.banip || {},
			barColor: '#3b82f6',
			logMode: this.banipLogMode,
			onModeChange: function(m) { self.banipLogMode = m; self.rerenderTabs(); },
			cards: [
				['k1', 'SSH 登录失败', '#fff1f2', '#fecdd3', '#e11d48'],
				['k2', '网络拦截', '#fffbeb', '#fde68a', '#d97706'],
				['k3', '新增封禁 IP', '#faf5ff', '#e9d5ff', '#9333ea'],
				['k4', 'SSH 登录成功', '#ecfdf5', '#a7f3d0', '#059669']
			],
			modes: [
				['k2', '最近拦截'],
				['k1', 'SSH 登录失败'],
				['k3', '封禁记录'],
				['k4', 'SSH 登录成功']
			]
		});

		// FlowWall Custom Isolation Blacklist Card
		var ipIn = E('input', { class: 'cbi-input-text', placeholder: '输入外部恶意 IP 或网段 如 194.180.48.162', style: 'width:240px;' });
		var rsIn = E('input', { class: 'cbi-input-text', placeholder: '封禁备注 如 恶意扫描', style: 'width:180px;' });
		var nftPre = E('pre', { style: 'background:#0f172a;color:#e2e8f0;padding:12px;border-radius:8px;font-size:12px;display:none;overflow:auto;margin-top:10px;' });

		var fwCard = E('div', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:18px 20px;' }, [
			E('h4', { style: 'margin:0 0 10px 0;font-size:15px;' },
				'FlowWall 本机隔离黑名单（table inet flowwall · 自动豁免 10.172.100.0/24 防止管理锁死 · 当前封禁 ' + (fw.blacklist_count || 0) + ' 项）'),
			E('div', { style: 'display:flex;gap:10px;flex-wrap:wrap;' }, [
				ipIn, rsIn,
				E('button', {
					class: 'btn cbi-button cbi-button-apply',
					click: function() {
						callBanIp(ipIn.value, rsIn.value).then(function(r) {
							ui.addNotification(null, E('p', r.message || ''), r.ok ? 'info' : 'error');
							self.reloadAll();
						});
					}
				}, '立即封禁 IP'),
				E('button', {
					class: 'btn cbi-button cbi-button-neutral',
					click: function() {
						callNftPreview().then(function(r) {
							nftPre.style.display = nftPre.style.display === 'none' ? 'block' : 'none';
							nftPre.textContent = r.script || '';
						});
					}
				}, '查看隔离 nftables 规则集')
			]),
			nftPre,
			(fw.blacklist && fw.blacklist.length) ? E('table', { class: 'table', style: 'margin-top:12px;' }, fw.blacklist.map(function(item) {
				var ip = item.ip || item;
				return E('tr', { class: 'tr' }, [
					E('td', { class: 'td', style: 'font-family:monospace;font-weight:600;' }, ip),
					E('td', { class: 'td' }, item.reason || '手动封禁'),
					E('td', { class: 'td' }, item.ts ? fmtStamp(item.ts) : '-'),
					E('td', { class: 'td' }, E('button', {
						class: 'btn cbi-button cbi-button-remove',
						click: function() {
							callUnbanIp(ip).then(function(r) {
								ui.addNotification(null, E('p', r.message || ''), 'info');
								self.reloadAll();
							});
						}
					}, '解封'))
				]);
			})) : ''
		]);

		// Native Integrated Security Center (All-in-One banIP + Gately replacement, zero external dependency!)
		var nsec = data.native_security || {};
		var ncfg = nsec.config || {};
		var availFeeds = nsec.available_feeds || [
			['spamhaus_drop', 'Spamhaus DROP 恶意网段'],
			['feodo', 'Feodo Tracker 僵尸网络 C2'],
			['blocklist_ssh', 'Blocklist.de SSH 暴破源'],
			['firehol_l1', 'FireHOL Level 1 综合威胁库'],
			['emerging_threats', 'EmergingThreats 失陷主机']
		];
		var activeFeeds = ncfg.threat_feeds || ['spamhaus_drop', 'feodo', 'blocklist_ssh'];
		var feedChecks = {};

		var chkNative = E('input', { type: 'checkbox', checked: ncfg.native_enabled !== false ? 'checked' : null });
		var chkThreat = E('input', { type: 'checkbox', checked: ncfg.threat_intel_enabled !== false ? 'checked' : null });
		var chkHp = E('input', { type: 'checkbox', checked: ncfg.honeypot_enabled !== false ? 'checked' : null });
		var chkSsh = E('input', { type: 'checkbox', checked: ncfg.ssh_guard_enabled !== false ? 'checked' : null });
		var chkScan = E('input', { type: 'checkbox', checked: ncfg.scan_guard_enabled !== false ? 'checked' : null });

		var inHpPorts = E('input', {
			class: 'cbi-input-text',
			value: (ncfg.honeypot_ports || [23, 2323, 3389, 5900, 1433, 6379]).join(', '),
			placeholder: '如 23, 2323, 3389, 5900, 1433, 6379',
			style: 'width:240px;'
		});
		var inSshFails = E('input', { class: 'cbi-input-text', type: 'number', value: String(ncfg.ssh_max_fails || 5), style: 'width:76px;' });
		var inScanRate = E('input', { class: 'cbi-input-text', type: 'number', value: String(ncfg.scan_rate_per_sec || 45), style: 'width:76px;' });
		var inBanHours = E('input', { class: 'cbi-input-text', type: 'number', value: String(ncfg.auto_ban_hours || 24), style: 'width:76px;' });

		var btnUpdThreat = E('button', {
			class: 'btn cbi-button cbi-button-action',
			click: function() {
				btnUpdThreat.disabled = true;
				btnUpdThreat.textContent = '正在拉取开源威胁情报…';
				callUpdateThreatFeeds().then(function(r) {
					ui.addNotification(null, E('p', r.message || '威胁情报更新完成'), r.ok ? 'info' : 'error');
					btnUpdThreat.disabled = false;
					btnUpdThreat.textContent = '立即更新威胁情报库';
					self.reloadAll();
				}).catch(function() {
					btnUpdThreat.disabled = false;
					btnUpdThreat.textContent = '立即更新威胁情报库';
				});
			}
		}, '立即更新威胁情报库');

		var nCounts = nsec.counts_24h || {};
		var nativeSecCard = E('div', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:18px 20px;margin-bottom:16px;' }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;' }, [
				E('div', {}, [
					E('strong', { style: 'font-size:16px;color:#0f172a;' }, 'FlowWall 原生集成安全防护中心（单包即装即用 · 内置威胁情报 + 蜜罐 + SSH暴破 + 防扫描）'),
					E('div', { style: 'font-size:12px;color:#64748b;margin-top:2px;' },
						'无需额外安装 banIP 或 Gately，所有规则独立运行在 table inet flowwall 并自动豁免所有 RFC1918 内网段防锁死。')
				]),
				E('span', { style: 'font-size:12px;padding:3px 10px;border-radius:999px;background:#eef2ff;color:#4338ca;font-weight:600;' },
					'威胁库 ' + Number(nsec.threat_count || 0).toLocaleString() + ' 条 · 自动封禁 ' + Number(nsec.autoban_count || 0) + ' 个 · 24H事件 ' +
					(Number(nCounts.honeypot || 0) + Number(nCounts.ssh_fail || 0) + Number(nCounts.scan || 0)))
			]),
			E('div', { style: 'display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;font-size:13px;margin-bottom:12px;' }, [
				E('label', { style: 'display:flex;align-items:center;gap:8px;font-weight:600;' }, [chkNative, '启用 FlowWall 原生集成防护总开关']),
				E('label', { style: 'display:flex;align-items:center;gap:8px;' }, [chkThreat, '威胁情报自动封禁（替代 banIP）']),
				E('label', { style: 'display:flex;align-items:center;gap:8px;' }, [chkHp, '蜜罐诱饵端口捕获（替代 Gately 蜜罐）']),
				E('label', { style: 'display:flex;align-items:center;gap:8px;' }, [chkSsh, 'SSH 暴破自动封禁']),
				E('label', { style: 'display:flex;align-items:center;gap:8px;' }, [chkScan, '高频端口扫描 / SYN 泛洪拦截'])
			]),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:12px;align-items:center;font-size:12.5px;padding:10px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;margin-bottom:12px;' }, [
				E('span', { style: 'font-weight:600;color:#334155;' }, '威胁情报源：')
			].concat(availFeeds.map(function(f) {
				var cb = E('input', { type: 'checkbox', checked: activeFeeds.indexOf(f[0]) !== -1 ? 'checked' : null });
				feedChecks[f[0]] = cb;
				return E('label', { style: 'display:inline-flex;align-items:center;gap:5px;cursor:pointer;' }, [cb, f[1]]);
			}))),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:12px;align-items:center;font-size:12.5px;margin-bottom:12px;' }, [
				E('span', {}, ['蜜罐诱饵端口：', inHpPorts]),
				E('span', {}, ['SSH 失败阈值(次/5分)：', inSshFails]),
				E('span', {}, ['SYN 扫描阈值(包/秒)：', inScanRate]),
				E('span', {}, ['自动封禁时长(小时)：', inBanHours])
			]),
			E('div', { style: 'display:flex;flex-wrap:wrap;gap:10px;align-items:center;' }, [
				E('button', {
					class: 'btn cbi-button cbi-button-apply',
					click: function() {
						var chosenFeeds = Object.keys(feedChecks).filter(function(k) { return feedChecks[k].checked; });
						var portsArr = inHpPorts.value.split(/[,\s]+/).map(function(x) { return parseInt(x, 10); }).filter(function(n) { return n >= 1 && n <= 65535; });
						callSaveSecCfg(
							chkNative.checked, chkThreat.checked, chosenFeeds,
							chkHp.checked, portsArr, chkSsh.checked,
							parseInt(inSshFails.value, 10) || 5, chkScan.checked,
							parseInt(inScanRate.value, 10) || 45, parseInt(inBanHours.value, 10) || 24
						).then(function(r) {
							ui.addNotification(null, E('p', r.message || '已保存'), r.ok ? 'info' : 'error');
							self.reloadAll();
						});
					}
				}, '保存并热生效原生防护策略'),
				btnUpdThreat,
				nsec.threat_updated_ts ? E('span', { style: 'font-size:12px;color:#64748b;' }, '最近威胁库更新：' + fmtDateTime(nsec.threat_updated_ts)) : ''
			])
		]);

		// Native FlowWall Security Monitor Panel (Always visible, with 1-click Unban for auto-banned IPs!)
		var autoBans = nsec.auto_bans || [];
		var nEvents = nsec.recent_events || [];
		var nativeMonitorCard = E('div', { style: 'background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:18px 20px;margin-bottom:16px;' }, [
			E('div', { style: 'display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:12px;' }, [
				E('strong', { style: 'font-size:16px;color:#0f172a;' }, 'FlowWall 原生防线实时监控（蜜罐 · 威胁情报 · SSH暴破 · 异常终端）'),
				E('span', { style: 'font-size:12px;font-weight:600;color:#059669;' },
					(ncfg.native_enabled !== false ? '● 原生防线运行中' : '● 原生防线已暂停'))
			]),
			E('div', { class: 'fw-sec-cards' }, [
				['蜜罐诱饵捕获 (24H)', Number(nCounts.honeypot || 0), '#fff1f2', '#fecdd3', '#e11d48'],
				['威胁情报恶意 IP 集', Number(nsec.threat_count || 0), '#fffbeb', '#fde68a', '#d97706'],
				['自动封禁恶意 IP', Number(nsec.autoban_count || 0), '#faf5ff', '#e9d5ff', '#9333ea'],
				['SSH暴破 / 扫描 / 异常', Number(nCounts.ssh_fail || 0) + Number(nCounts.scan || 0) + Number(nCounts.new_device || 0) + Number(nCounts.traffic_spike || 0), '#ecfdf5', '#a7f3d0', '#059669']
			].map(function(c) {
				return E('div', { style: 'background:' + c[2] + ';border:1px solid ' + c[3] + ';border-radius:12px;padding:13px 16px;' }, [
					E('div', { style: 'font-size:12.5px;color:#334155;margin-bottom:5px;' }, c[0]),
					E('div', { style: 'font-size:25px;font-weight:800;color:' + c[4] + ';font-variant-numeric:tabular-nums;' }, c[1].toLocaleString())
				]);
			})),
			autoBans.length ? E('div', { style: 'margin-bottom:14px;' }, [
				E('div', { style: 'font-size:13px;font-weight:700;margin-bottom:6px;' }, '当前自动封禁 IP（点击可立即解封）'),
				E('div', { class: 'fw-table-wrap', style: 'max-height:190px;overflow:auto;border:1px solid #e2e8f0;border-radius:8px;' }, [
					E('table', { class: 'table', style: 'margin:0;font-size:12.5px;' }, [
						E('tr', { class: 'tr table-titles' }, [
							E('th', { class: 'th' }, '攻击源 IP'),
							E('th', { class: 'th' }, '触发原因'),
							E('th', { class: 'th' }, '封禁时间'),
							E('th', { class: 'th' }, '操作')
						])
					].concat(autoBans.map(function(b) {
						return E('tr', { class: 'tr' }, [
							E('td', { class: 'td', style: 'font-family:monospace;font-weight:600;' }, b.ip),
							E('td', { class: 'td' }, b.reason || '-'),
							E('td', { class: 'td' }, fmtStamp(b.ts)),
							E('td', { class: 'td' }, E('button', {
								class: 'btn cbi-button cbi-button-apply',
								style: 'padding:1px 9px;font-size:11.5px;',
								click: function() {
									callUnbanAutoIp(b.ip).then(function(r) {
										ui.addNotification(null, E('p', r.message || ''), r.ok ? 'info' : 'error');
										self.reloadAll();
									});
								}
							}, '解封'))
						]);
					})))
				])
			]) : '',
			nEvents.length ? E('div', { class: 'fw-table-wrap', style: 'max-height:220px;overflow:auto;border:1px solid #e2e8f0;border-radius:8px;' }, [
				E('table', { class: 'table', style: 'margin:0;font-size:12.5px;' }, [
					E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, '时间'),
						E('th', { class: 'th' }, '类型'),
						E('th', { class: 'th' }, '来源 IP'),
						E('th', { class: 'th' }, '端口 / 通道'),
						E('th', { class: 'th' }, '事件详情')
					])
				].concat(nEvents.slice(0, 40).map(function(ev) {
					return E('tr', { class: 'tr' }, [
						E('td', { class: 'td', style: 'white-space:nowrap;' }, fmtStamp(ev.ts)),
						E('td', { class: 'td' }, ev.kind || '-'),
						E('td', { class: 'td', style: 'font-family:monospace;font-weight:600;' }, ev.ip || '-'),
						E('td', { class: 'td', style: 'font-family:monospace;' }, ev.port || '-'),
						E('td', { class: 'td' }, ev.detail || '-')
					]);
				})))
			]) : E('div', { style: 'font-size:12.5px;color:#94a3b8;' }, '近 24 小时暂无原生安全告警事件')
		]);

		var showLegacyGately = sec.gately && (sec.gately.active || ((sec.gately.recent && sec.gately.recent.all && sec.gately.recent.all.length) > 0));
		var showLegacyBanip = sec.banip && (sec.banip.active || ((sec.banip.recent && sec.banip.recent.k2 && sec.banip.recent.k2.length) > 0));
		var fwBlocks = [headerBar, nativeSecCard, nativeMonitorCard];
		if (showLegacyGately) fwBlocks.push(gatelyPanel);
		if (showLegacyBanip) fwBlocks.push(banipPanel);
		fwBlocks.push(fwCard);
		return E('div', {}, fwBlocks);
	},

	reloadAll: function() {
		var self = this;
		return Promise.all([
			callStatus(),
			callListApps(),
			callGetLogs(),
			callSecurityLogs(self.secDays || 1)
		]).then(function(res) {
			self.lastData = res[0] || {};
			self.appsData = res[1] || {};
			self.logsData = res[2] || {};
			self.secData = res[3] || {};
			self.rerenderTabs();
		});
	},

	rerenderTabs: function() {
		if (!this.tabBody || !this.tabBar) return;
		this._viewEpoch = (this._viewEpoch || 0) + 1;
		this._statusPending = false;
		this._activeHover = false;
		this._paintActive = null;
		this._catalogMatches = null;
		hideFlowTip();
		var self = this;
		var tabs = [
			['overview', '首页概览'],
			['signatures', '特征库'],
			['policies', '应用管控'],
			['firewall', '防火墙']
		];
		this.tabBar.innerHTML = '';
		tabs.forEach(function(t) {
			var active = self.activeTab === t[0];
			self.tabBar.appendChild(E('button', {
				class: 'btn ' + (active ? 'cbi-button-apply' : 'cbi-button-neutral'),
				style: 'font-weight:600;',
				click: function() { self.switchTab(t[0]); }
			}, t[1]));
		});

		this.tabBody.innerHTML = '';
		if (this.activeTab === 'overview')
			this.tabBody.appendChild(this.renderOverviewTab(this.lastData || {}));
		else if (this.activeTab === 'signatures')
			this.tabBody.appendChild(this.renderSignaturesTab(this.lastData || {}, this.appsData || {}, this.logsData || {}));
		else if (this.activeTab === 'policies')
			this.tabBody.appendChild(this.renderPoliciesTab(this.lastData || {}));
		else
			this.tabBody.appendChild(this.renderFirewallTab(this.lastData || {}, this.secData || {}));
	},

	render: function(loaded) {
		var self = this;
		ensureResponsiveCss();
		this.lastData = (loaded && loaded[0]) || {};
		this.appsData = (loaded && loaded[1]) || null;
		this.logsData = (loaded && loaded[2]) || null;
		this.secData = (loaded && loaded[3]) || null;

		this.tabBar = E('div', { class: 'fw-tabs' });
		this.tabBody = E('div');
		this.rerenderTabs();

		/* Silent background prefetch after first paint so switching tabs is instant too */
		setTimeout(function() {
			if (!self.appCatalog) self._ensureTabData('policies');
			if (!self.appsData || !self.logsData) self._ensureTabData('signatures');
			if (!self.secData) self._ensureTabData('firewall');
		}, 350);

		poll.add(function() {
			if (document.hidden || editingField() || self.activeTab === 'signatures') return Promise.resolve();
			var epoch = self._viewEpoch;
			var requests = [callStatus()];
			if (self.activeTab === 'firewall') requests.push(callSecurityLogs(self.secDays || 1));
			return Promise.all(requests).then(function(res) {
				if (self._viewEpoch !== epoch || !res[0] || document.hidden) return;
				self.lastData = res[0];
				if (res[1]) self.secData = res[1];
				if (editingField()) return;
				// 悬停时保留原节点及五元组，离开后再一次性更新图表和排行。
				if (self._verSpan && data && data.version) {
					self._verSpan.textContent = 'FlowWall v' + String(data.version).replace(/^v/i, '');
				}
				if (self._activeHover) self._statusPending = true;
				else self.rerenderTabs();
			});
		}, 8);

		// 动态刷新间隔：高性能路由 350ms，低配节能档自动放宽至 3000ms
		if (self._msTimer) clearInterval(self._msTimer);
		var liveMs = Math.max(300, Number((this.lastData.perf && this.lastData.perf.ui_live_ms) || 350));
		var liveBusy = false;
		self._msTimer = setInterval(function() {
			if (document.hidden || liveBusy || self.activeTab !== 'overview') return;
			var epoch = self._viewEpoch;
			liveBusy = true;
			callLive().then(function(lv) {
				if (!lv || self._viewEpoch !== epoch || document.hidden || self.activeTab !== 'overview') return;
				self._liveData = lv;
				self._liveAt = Date.now();
				var apps = liveApps(self);
				if (apps && self._paintActive && !self._activeHover) self._paintActive(apps);
				if (lv && lv.live_recog && (self.recogRange || 'live') === 'live') {
					if (self._kpiNonDomVal) self._kpiNonDomVal.textContent = samplePercent(lv.live_recog, 'non_domain_pct');
					if (self._kpiTotVal) self._kpiTotVal.textContent = samplePercent(lv.live_recog, 'total_pct');
					if (self._kpiTotSub) self._kpiTotSub.textContent = '实时 · ' + basis(lv.live_recog);
				}
			}).catch(function() {}).then(function() { liveBusy = false; });
		}, liveMs);

		var isDark = detectDarkMode();
		var tgIcon = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
		tgIcon.setAttribute('viewBox', '0 0 24 24');
		tgIcon.setAttribute('width', '14');
		tgIcon.setAttribute('height', '14');
		tgIcon.setAttribute('fill', 'currentColor');
		tgIcon.style.flex = '0 0 auto';
		var tgPath = document.createElementNS('http://www.w3.org/2000/svg', 'path');
		tgPath.setAttribute('d', 'M21.9 3.6c.3-.9-.5-1.7-1.4-1.3L2.4 9.5c-.9.4-.9 1.7.1 2l4.7 1.5 1.8 5.6c.3.8 1.3 1 1.9.4l2.7-2.6 4.7 3.5c.7.5 1.7.1 1.9-.7l1.7-15.6zm-3.6 3.3-8.4 7.5-.4 3.1-1.3-4.2 10.1-6.4z');
		tgIcon.appendChild(tgPath);

		var initVer = (this.lastData && this.lastData.version) ? String(this.lastData.version).replace(/^v/i, '') : '2.5.5-1';
		this._verSpan = E('span', { style: 'font-weight:600;color:var(--fw-text);' }, 'FlowWall v' + initVer);
		var footerEl = E('div', {
			class: 'fw-footer',
			style: 'margin-top:18px;padding:12px 4px 6px;border-top:1px solid var(--fw-border);display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;font-size:12px;color:var(--fw-muted);'
		}, [
			E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;' }, [
				this._verSpan,
				E('span', {}, '·'),
				E('span', {}, '统一流控防火墙')
			]),
			E('div', { style: 'display:flex;align-items:center;gap:12px;flex-wrap:wrap;' }, [
				E('a', {
					href: 'https://github.com/mateicq-pixel/luci-app-flowwall',
					target: '_blank',
					rel: 'noopener noreferrer',
					style: 'color:var(--fw-muted);text-decoration:none;'
				}, 'GitHub'),
				E('a', {
					href: 'https://t.me/DsFirewall',
					target: '_blank',
					rel: 'noopener noreferrer',
					style: 'color:var(--fw-muted);text-decoration:none;'
				}, 'Telegram @DsFirewall')
			])
		]);

		var rootEl = E('div', { class: 'cbi-map fw-root' + (isDark ? ' fw-dark' : '') }, [
			E('div', { class: 'fw-header' }, [
				E('h2', { style: 'margin:0;' }, '流控防火墙 · FlowWall'),
				E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;' }, [
					E('a', {
						class: 'fw-tg-pill',
						href: 'https://t.me/DsFirewall',
						target: '_blank',
						rel: 'noopener noreferrer',
						title: 'Telegram 联系作者 @DsFirewall'
					}, [tgIcon, E('span', {}, '@DsFirewall')]),
					E('span', {
						style: 'font-size:12px;padding:4px 10px;border-radius:999px;background:' +
							(this.lastData.daemon_running ? '#dcfce7;color:#166534' : '#fef3c7;color:#92400e')
					}, this.lastData.daemon_running
						? '● flowwalld 引擎运行中'
						: '● 守护进程未启动')
				])
			]),
			E('div', { class: 'cbi-map-descr', style: 'margin-bottom:12px;color:var(--fw-muted);' },
				'集应用时长/流量可视化、无上限持续自进化特征库、终端活跃应用与一键禁网管控、以及原生安全防线与日志监控于一体。'
			),
			this.tabBar,
			this.tabBody,
			footerEl
		]);
		var syncTheme = function() {
			rootEl.classList.toggle('fw-dark', detectDarkMode());
		};
		requestAnimationFrame(syncTheme);
		try {
			var mo = new MutationObserver(syncTheme);
			mo.observe(document.documentElement, { attributes: true, attributeFilter: ['class', 'data-theme', 'data-darkmode', 'style'] });
			if (document.body) mo.observe(document.body, { attributes: true, attributeFilter: ['class', 'data-theme', 'data-darkmode', 'style'] });
			if (window.matchMedia) window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', syncTheme);
		} catch (e) {}
		return rootEl;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

