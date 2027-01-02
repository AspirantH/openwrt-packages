'use strict';
'require baseclass';

var NS = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs, children) {
	var el = document.createElementNS(NS, tag);
	if (attrs) {
		Object.keys(attrs).forEach(function(k) {
			el.setAttribute(k, String(attrs[k]));
		});
	}
	if (children) {
		children.forEach(function(c) {
			if (typeof c === 'string')
				el.appendChild(document.createTextNode(c));
			else if (c)
				el.appendChild(c);
		});
	}
	return el;
}

// Curated brand visual registry: [bgHex1, bgHex2, glyphTypeOrText, fgHex]
// glyphType starts with '@' for custom vector path, otherwise crisp monogram text
var BRAND_REGISTRY = [
	[['微信', 'wechat', 'weixin'], ['#07c160', '#059669', '@chat2', '#ffffff']],
	[['qq'], ['#0ea5e9', '#0284c7', 'QQ', '#ffffff']],
	[['telegram'], ['#38bdf8', '#0284c7', '@plane', '#ffffff']],
	[['飞书', 'feishu', 'lark'], ['#00d6b9', '#3370ff', '@feishu', '#ffffff']],
	[['钉钉', 'dingtalk'], ['#2563eb', '#1d4ed8', '@bolt', '#ffffff']],
	[['企业微信'], ['#3b82f6', '#1d4ed8', '企', '#ffffff']],
	[['discord'], ['#6366f1', '#4f46e5', '@game', '#ffffff']],
	[['whatsapp'], ['#22c55e', '#16a34a', '@phone', '#ffffff']],

	[['抖音', 'tiktok', 'douyin'], ['#111827', '#ec4899', '@music', '#22d3ee']],
	[['红果短剧', '红果'], ['#f97316', '#ef4444', '@play', '#ffffff']],
	[['哔哩哔哩', 'bilibili'], ['#fb7185', '#f43f5e', '@tv', '#ffffff']],
	[['youtube'], ['#ef4444', '#dc2626', '@play', '#ffffff']],
	[['快手', 'kuaishou'], ['#fb923c', '#ea580c', '快', '#ffffff']],
	[['爱奇艺', 'iqiyi'], ['#22c55e', '#15803d', 'iQ', '#ffffff']],
	[['腾讯视频'], ['#3b82f6', '#f97316', '@play', '#ffffff']],
	[['优酷', 'youku'], ['#38bdf8', '#ef4444', '优', '#ffffff']],
	[['芒果tv', 'mgtv'], ['#fb923c', '#f97316', '芒', '#ffffff']],
	[['netflix'], ['#dc2626', '#991b1b', 'N', '#ffffff']],
	[['emby', 'jellyfin', 'plex'], ['#52b54b', '#3e9938', '@emby', '#ffffff']],
	[['spotify'], ['#22c55e', '#15803d', '@music', '#ffffff']],
	[['网易云音乐', 'netease'], ['#ef4444', '#b91c1c', '@music', '#ffffff']],
	[['qq音乐', '汽水音乐'], ['#10b981', '#059669', '@music', '#ffffff']],
	[['华为音乐', 'huawei_music', 'himusic'], ['#e11d48', '#be123c', '@music', '#ffffff']],

	[['gemini'], ['#4f46e5', '#06b6d4', '@spark', '#ffffff']],
	[['chatgpt', 'openai'], ['#10a37f', '#0d9488', '@spark', '#ffffff']],
	[['deepseek'], ['#3b82f6', '#1d4ed8', 'DS', '#ffffff']],
	[['claude', 'anthropic'], ['#d97706', '#b45309', '@spark', '#ffffff']],
	[['豆包', 'doubao'], ['#3b82f6', '#6366f1', '豆', '#ffffff']],
	[['kimi'], ['#1e293b', '#334155', 'K', '#ffffff']],
	[['通义千问', 'qwen'], ['#6366f1', '#4338ca', '千', '#ffffff']],
	[['copilot'], ['#0ea5e9', '#6366f1', '@spark', '#ffffff']],
	[['workbuddy', 'codebuddy'], ['#111827', '#2563eb', 'WB', '#ffffff']],

	[['淘宝', 'taobao', '天猫', 'tmall'], ['#f97316', '#ea580c', '淘', '#ffffff']],
	[['京东', 'jd'], ['#ef4444', '#dc2626', 'JD', '#ffffff']],
	[['拼多多', 'pinduoduo'], ['#ef4444', '#f97316', '拼', '#ffffff']],
	[['美团', 'meituan'], ['#facc15', '#eab308', '美', '#1e293b']],
	[['闲鱼'], ['#facc15', '#f59e0b', '闲', '#1e293b']],
	[['小红书', 'xiaohongshu'], ['#f43f5e', '#e11d48', '红', '#ffffff']],
	[['微博', 'weibo'], ['#f97316', '#dc2626', '微', '#ffffff']],
	[['知乎', 'zhihu'], ['#2563eb', '#1d4ed8', '知', '#ffffff']],
	[['今日头条', 'toutiao'], ['#ef4444', '#dc2626', '头', '#ffffff']],
	[['番茄小说'], ['#f97316', '#ea580c', '番', '#ffffff']],

	[['google play', 'playstore'], ['#ffffff', '#f8fafc', '@gplay', '#4285f4']],
	[['google'], ['#4285f4', '#34a853', 'G', '#ffffff']],
	[['apple', 'icloud', 'app store', 'applestore'], ['#334155', '#0f172a', '@apple', '#ffffff']],
	[['microsoft edge', 'edge'], ['#0ea5e9', '#10b981', 'E', '#ffffff']],
	[['onedrive'], ['#0284c7', '#2563eb', '@cloud', '#ffffff']],
	[['microsoft', 'm365', 'office'], ['#2563eb', '#0ea5e9', '@grid', '#ffffff']],
	[['远程桌面', 'rdp'], ['#d83b01', '#b32d00', '@rdp', '#ffffff']],
	[['openclash', 'clash'], ['#2563eb', '#4f46e5', '@clash_cat', '#ffffff']],
	[['vpn/隧道', 'vpn/内网穿透', 'wireguard', '路由器/代理隧道'], ['#10b981', '#047857', '@shield', '#ffffff']],
	[['ssh远程连接', 'ssh'], ['#1e293b', '#0f172a', '@code', '#ffffff']],
	[['ddns', '动态dns', 'duckdns'], ['#0ea5e9', '#2563eb', '@globe', '#ffffff']],
	[['github'], ['#1e293b', '#0f172a', '@code', '#ffffff']],
	[['cloudflare'], ['#f97316', '#f59e0b', '@cloud', '#ffffff']],
	[['华为智慧生活', 'hilink', 'huawei_iot'], ['#0a59f7', '#2563eb', '@hilink', '#ffffff']],
	[['华为', 'huaweicloud', 'huawei'], ['#ef4444', '#b91c1c', '华', '#ffffff']],
	[['hamachi'], ['#0072ce', '#004c97', '@hamachi', '#ffffff']],
	[['websocket'], ['#0f766e', '#0d9488', '@websocket', '#ffffff']],
	[['重庆本地', '本地服务'], ['#0ea5e9', '#0284c7', '@city', '#ffffff']],
	[['阿里', 'aliyun', 'alibaba'], ['#f97316', '#ea580c', '阿', '#ffffff']],
	[['腾讯', 'qcloud'], ['#2563eb', '#1d4ed8', '腾', '#ffffff']],
	[['百度', 'baidu'], ['#2563eb', '#1e40af', '度', '#ffffff']],
	[['字节', 'bytedance', '火山'], ['#3b82f6', '#06b6d4', '字', '#ffffff']],
	[['小米', 'xiaomi', 'miui'], ['#f97316', '#ea580c', 'MI', '#ffffff']],

	[['飞牛', 'fnos', 'nas'], ['#0ea5e9', '#2563eb', '@server', '#ffffff']],
	[['自建'], ['#0d9488', '#0f766e', '@server', '#ffffff']],
	[['motrix', 'bittorrent', 'bt下载', 'qbittorrent', 'p2p'], ['#8b5cf6', '#6d28d9', '@download', '#ffffff']],
	[['迅雷', 'thunder'], ['#3b82f6', '#1d4ed8', '@bolt', '#ffffff']],
	[['steam'], ['#1e293b', '#1d4ed8', '@game', '#ffffff']],
	[['王者', '原神', '米哈游', '游戏', 'epic', 'riot', 'valorant'], ['#7c3aed', '#ec4899', '@game', '#ffffff']],
	[['wireguard', 'vpn', 'openclash', '代理'], ['#10b981', '#047857', '@shield', '#ffffff']],
	[['ssh'], ['#334155', '#0f172a', '>_', '#38bdf8']],
	[['speedtest', '测速'], ['#06b6d4', '#2563eb', '@bolt', '#ffffff']]
];

var PALETTE = [
	['#3b82f6', '#1d4ed8'], ['#10b981', '#059669'], ['#8b5cf6', '#6d28d9'],
	['#f59e0b', '#d97706'], ['#ec4899', '#db2777'], ['#06b6d4', '#0891b2'],
	['#6366f1', '#4f46e5'], ['#f97316', '#ea580c'], ['#14b8a6', '#0d9488'],
	['#ef4444', '#dc2626'], ['#84cc16', '#65a30d'], ['#0ea5e9', '#0284c7']
];

var PIE_COLORS = [
	'#3b82f6', '#10b981', '#8b5cf6', '#f59e0b', '#06b6d4',
	'#ec4899', '#6366f1', '#f97316', '#14b8a6', '#ef4444', '#94a3b8'
];

function hashStr(s) {
	var h = 2166136261;
	for (var i = 0; i < s.length; i++) {
		h ^= s.charCodeAt(i);
		h = Math.imul(h, 16777619);
	}
	return h >>> 0;
}

function lookupBrand(name) {
	var low = String(name || '').toLowerCase();
	for (var i = 0; i < BRAND_REGISTRY.length; i++) {
		var keys = BRAND_REGISTRY[i][0];
		for (var j = 0; j < keys.length; j++) {
			if (low.indexOf(keys[j]) !== -1)
				return BRAND_REGISTRY[i][1];
		}
	}
	var idx = hashStr(low) % PALETTE.length;
	var clean = String(name || '?').replace(/[^\u4e00-\u9fa5a-zA-Z0-9]/g, '');
	var label = clean ? (/[\u4e00-\u9fa5]/.test(clean[0]) ? clean[0] : clean.slice(0, 2).toUpperCase()) : '?';
	return [PALETTE[idx][0], PALETTE[idx][1], label, '#ffffff'];
}

function buildGlyphNode(glyph, fg) {
	switch (glyph) {
		case '@play':
			return svgEl('path', { d: 'M9.5 7.5L17.5 12L9.5 16.5Z', fill: fg });
		case '@chat2':
			return svgEl('path', { d: 'M6.5 9.5a5 4.2 0 1 1 8.5 3l1.3 1.8-2.2-.6a5.5 4.2 0 0 1-7.6-4.2z', fill: fg });
		case '@plane':
			return svgEl('path', { d: 'M18 6.5L5.5 11.5l4.2 1.6 1.8 4.4 2.4-2.6 3.1 2.2z', fill: fg });
		case '@spark':
			return svgEl('path', { d: 'M12 5.2l1.8 4.8 4.8 1.8-4.8 1.8-1.8 4.8-1.8-4.8-4.8-1.8 4.8-1.8z', fill: fg });
		case '@cloud':
			return svgEl('path', { d: 'M8.5 16.5h7.2a3.2 3.2 0 0 0 .4-6.3 4.5 4.5 0 0 0-8.6 1.2A2.7 2.7 0 0 0 8.5 16.5z', fill: fg });
		case '@bolt':
			return svgEl('path', { d: 'M13.2 5.5L7.8 12.5h3.7l-.9 6 5.6-7.2h-3.7z', fill: fg });
		case '@music':
			return svgEl('path', { d: 'M15 6.5v7.8a2.3 2.3 0 1 1-1.6-2.2V8.6l-3.8 1v5.7a2.3 2.3 0 1 1-1.6-2.2V8.2z', fill: fg });
		case '@tv':
			return svgEl('g', { fill: 'none', stroke: fg, 'stroke-width': '1.8', 'stroke-linecap': 'round' }, [
				svgEl('rect', { x: 6, y: 8, width: 12, height: 8.5, rx: 2 }),
				svgEl('path', { d: 'M9 5.8L11.2 8M15 5.8L12.8 8' })
			]);
		case '@grid':
			return svgEl('g', { fill: fg }, [
				svgEl('rect', { x: 6.5, y: 6.5, width: 5, height: 5, rx: 0.8 }),
				svgEl('rect', { x: 12.5, y: 6.5, width: 5, height: 5, rx: 0.8 }),
				svgEl('rect', { x: 6.5, y: 12.5, width: 5, height: 5, rx: 0.8 }),
				svgEl('rect', { x: 12.5, y: 12.5, width: 5, height: 5, rx: 0.8 })
			]);
		case '@download':
			return svgEl('path', { d: 'M12 6v7.5m0 0l-3.2-3.2m3.2 3.2l3.2-3.2M7 17.2h10', stroke: fg, 'stroke-width': '2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', fill: 'none' });
		case '@server':
			return svgEl('g', { fill: 'none', stroke: fg, 'stroke-width': '1.7' }, [
				svgEl('rect', { x: 6, y: 6.5, width: 12, height: 4.5, rx: 1.2 }),
				svgEl('rect', { x: 6, y: 13, width: 12, height: 4.5, rx: 1.2 }),
				svgEl('circle', { cx: 8.5, cy: 8.8, r: 0.8, fill: fg }),
				svgEl('circle', { cx: 8.5, cy: 15.2, r: 0.8, fill: fg })
			]);
		case '@game':
			return svgEl('path', { d: 'M7.5 9.5h9a2.5 2.5 0 0 1 2.2 3.6l-1.1 2.4a1.6 1.6 0 0 1-2.6.4l-1.4-1.4h-3.2L9 15.9a1.6 1.6 0 0 1-2.6-.4l-1.1-2.4A2.5 2.5 0 0 1 7.5 9.5z', fill: fg });
		case '@shield':
			return svgEl('path', { d: 'M12 5.5l5.5 2.2v4.2c0 3.4-2.3 5.8-5.5 6.8-3.2-1-5.5-3.4-5.5-6.8V7.7z', fill: fg });
		case '@code':
			return svgEl('path', { d: 'M9.5 9L6.5 12l3 3M14.5 9l3 3-3 3', stroke: fg, 'stroke-width': '1.9', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', fill: 'none' });
		case '@feishu':
			return svgEl('path', { d: 'M6.5 14.5L11 7.5l6.5 3.2-4.2 6.3z', fill: fg });
		case '@phone':
			return svgEl('path', { d: 'M8.5 7.2c.5-.4 1.3-.3 1.7.3l1.1 1.7c.3.5.2 1.1-.2 1.5l-.8.8a8.5 8.5 0 0 0 3.4 3.4l.8-.8c.4-.4 1-.5 1.5-.2l1.7 1.1c.6.4.7 1.2.3 1.7l-.9 1c-.8.8-2 .9-3 .5A13.5 13.5 0 0 1 7 10.2c-.4-1-.3-2.2.5-3z', fill: fg });
		case '@apple':
			return svgEl('circle', { cx: 12, cy: 12.5, r: 4.8, fill: fg });
		case '@gplay':
			return svgEl('g', {}, [
				svgEl('path', { d: 'M6.8 5.2c-.3.3-.5.8-.5 1.4v10.8c0 .6.2 1.1.5 1.4l6.6-6.8-6.6-6.8z', fill: '#4285f4' }),
				svgEl('path', { d: 'M15.6 9.8L8.2 5.5c-.6-.3-1.1-.3-1.4-.3l6.6 6.8 2.2-2.2z', fill: '#34a853' }),
				svgEl('path', { d: 'M15.6 14.2l-2.2-2.2-6.6 6.8c.3 0 .8 0 1.4-.3l7.4-4.3z', fill: '#ea4335' }),
				svgEl('path', { d: 'M18.3 11.3l-2.7-1.5-2.2 2.2 2.2 2.2 2.7-1.5c.8-.5.8-1 0-1.4z', fill: '#fbbc05' })
			]);
		case '@emby':
			return svgEl('g', {}, [
				svgEl('rect', { x: 6.2, y: 6.2, width: 11.6, height: 11.6, rx: 2.2, transform: 'rotate(45 12 12)', fill: 'rgba(255,255,255,0.22)' }),
				svgEl('path', { d: 'M10 8.2L16.8 12L10 15.8Z', fill: fg })
			]);
		case '@hilink':
			return svgEl('g', { fill: 'none', stroke: fg, 'stroke-width': '1.7', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }, [
				svgEl('path', { d: 'M5.5 11.2L12 5.8l6.5 5.4' }),
				svgEl('path', { d: 'M7.5 10.5v7h9v-7' }),
				svgEl('path', { d: 'M10 14.5a2.8 2.8 0 0 1 4 0' }),
				svgEl('circle', { cx: 12, cy: 16.2, r: 0.8, fill: fg, stroke: 'none' })
			]);
		case '@hamachi':
			return svgEl('g', {}, [
				svgEl('path', { d: 'M12 7.2L7.5 15.5h9L12 7.2z', fill: 'none', stroke: fg, 'stroke-width': '1.6' }),
				svgEl('circle', { cx: 12, cy: 7.2, r: 2.1, fill: fg }),
				svgEl('circle', { cx: 7.5, cy: 15.5, r: 2.1, fill: fg }),
				svgEl('circle', { cx: 16.5, cy: 15.5, r: 2.1, fill: fg })
			]);
		case '@clash_cat':
			return svgEl('g', {}, [
				svgEl('path', { d: 'M6.4 6.0L9.5 9.0Q12 8.2 14.5 9.0L17.6 6.0L18.2 12.5Q18.2 17.6 12 18.4Q5.8 17.6 5.8 12.5Z', fill: fg }),
				svgEl('circle', { cx: 9.6, cy: 13.0, r: 1.2, fill: '#2563eb' }),
				svgEl('circle', { cx: 14.4, cy: 13.0, r: 1.2, fill: '#2563eb' }),
				svgEl('path', { d: 'M11.1 15.2L12 16.1L12.9 15.2', fill: 'none', stroke: '#2563eb', 'stroke-width': '1.2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' })
			]);
		case '@rdp':
			return svgEl('path', { d: 'M10.5 7.5L6.5 11.5l4 4M13.5 8.5l4 4-4 4', stroke: fg, 'stroke-width': '2.1', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', fill: 'none' });
		case '@websocket':
			return svgEl('path', { d: 'M6 9.5h11m0 0l-3-2.8m3 2.8l-3 2.8M18 14.5H7m0 0l3-2.8m-3 2.8l3 2.8', stroke: fg, 'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', fill: 'none' });
		case '@city':
			return svgEl('g', { fill: fg }, [
				svgEl('rect', { x: 5.5, y: 10, width: 3.5, height: 8, rx: 0.6 }),
				svgEl('rect', { x: 10.2, y: 6.2, width: 4, height: 11.8, rx: 0.6 }),
				svgEl('rect', { x: 15.4, y: 12, width: 3.2, height: 6, rx: 0.6 })
			]);
		default:
			var fsize = glyph.length > 1 ? '9.2' : '11';
			return svgEl('text', {
				x: '12', y: '15.8',
				'text-anchor': 'middle',
				fill: fg,
				'font-size': fsize,
				'font-weight': '700',
				'font-family': 'system-ui,-apple-system,sans-serif'
			}, [glyph]);
	}
}

var _uidCounter = 0;
var _iconMap = null;
var _iconMapLower = {};
var _iconFetchPromise = null;

var ICON_ALIASES = {
	'google服务': 'Google',
	'google': 'Google',
	'google play': 'Google Play',
	'deepseek ai': 'DeepSeek',
	'bittorrent / motrix': 'Motrix',
	'bt下载': 'Motrix',
	'microsoft / m365': 'Microsoft 365',
	'microsoft': 'Microsoft',
	'huaweicloud': '华为云',
	'阿里服务': '阿里云',
	'腾讯服务': '腾讯云',
	'小米服务': '小米',
	'字节监控': '字节跳动',
	'chinaunicom': '中国联通'
};

function ensureUserIconMap() {
	if (_iconMap !== null) return Promise.resolve(_iconMap);
	if (_iconFetchPromise) return _iconFetchPromise;
	_iconFetchPromise = fetch('/luci-static/resources/flowwall/app_icons/name_map.json?v=fw2', { cache: 'no-cache' })
		.then(function(r) { return r.ok ? r.json() : {}; })
		.catch(function() { return {}; })
		.then(function(m) {
			_iconMap = m || {};
			_iconMapLower = {};
			Object.keys(_iconMap).forEach(function(k) {
				_iconMapLower[k.toLowerCase()] = _iconMap[k];
			});
			return _iconMap;
		});
	return _iconFetchPromise;
}

function resolveUserIconId(name) {
	if (!_iconMap) return null;
	var s = String(name || '').trim();
	if (!s) return null;
	if (_iconMap[s] != null) return _iconMap[s];
	var low = s.toLowerCase();
	if (_iconMapLower[low] != null) return _iconMapLower[low];
	var aliased = ICON_ALIASES[low];
	if (aliased) {
		if (_iconMap[aliased] != null) return _iconMap[aliased];
		if (_iconMapLower[aliased.toLowerCase()] != null) return _iconMapLower[aliased.toLowerCase()];
	}
	// Strip trailing '服务' / ' AI' / 'CDN' and retry
	var stripped = s.replace(/(服务|CDN|\s+AI)$/i, '').trim();
	if (stripped && stripped !== s) {
		if (_iconMap[stripped] != null) return _iconMap[stripped];
		if (_iconMapLower[stripped.toLowerCase()] != null) return _iconMapLower[stripped.toLowerCase()];
	}
	return null;
}

function buildSvgBadge(name, sz) {
	var b = lookupBrand(name);
	var gid = 'fwg_' + (++_uidCounter);
	var grad = svgEl('linearGradient', { id: gid, x1: '0%', y1: '0%', x2: '100%', y2: '100%' }, [
		svgEl('stop', { offset: '0%', 'stop-color': b[0] }),
		svgEl('stop', { offset: '100%', 'stop-color': b[1] })
	]);
	return svgEl('svg', {
		viewBox: '0 0 24 24',
		width: sz,
		height: sz,
		style: 'display:block;border-radius:6px;'
	}, [
		svgEl('defs', {}, [grad]),
		svgEl('rect', { x: 1, y: 1, width: 22, height: 22, rx: 6, fill: 'url(#' + gid + ')' }),
		buildGlyphNode(b[2], b[3])
	]);
}

function appIcon(name, size) {
	var sz = size || 24;
	var wrap = E('span', {
		style: 'display:inline-flex;align-items:center;justify-content:center;width:' + sz + 'px;height:' + sz + 'px;flex:none;vertical-align:middle;'
	});

	function mountImgOrSvg() {
		var id = resolveUserIconId(name);
		wrap.innerHTML = '';
		if (id != null) {
			var img = E('img', {
				src: '/luci-static/resources/flowwall/app_icons/' + id + '.png',
				width: sz,
				height: sz,
				loading: 'lazy',
				style: 'width:' + sz + 'px;height:' + sz + 'px;border-radius:6px;object-fit:contain;display:block;'
			});
			img.onerror = function() {
				wrap.innerHTML = '';
				wrap.appendChild(buildSvgBadge(name, sz));
			};
			wrap.appendChild(img);
		} else {
			wrap.appendChild(buildSvgBadge(name, sz));
		}
	}

	if (_iconMap !== null) {
		mountImgOrSvg();
	} else {
		wrap.appendChild(buildSvgBadge(name, sz));
		ensureUserIconMap().then(function() {
			if (resolveUserIconId(name) != null)
				mountImgOrSvg();
		});
	}
	return wrap;
}

function polarToCartesian(cx, cy, r, angleDeg) {
	var rad = (angleDeg - 90) * Math.PI / 180.0;
	return { x: cx + r * Math.cos(rad), y: cy + r * Math.sin(rad) };
}

function donutArcPath(cx, cy, rOuter, rInner, startAngle, endAngle) {
	if (endAngle - startAngle >= 359.95) {
		endAngle = startAngle + 359.95;
	}
	var p1 = polarToCartesian(cx, cy, rOuter, endAngle);
	var p2 = polarToCartesian(cx, cy, rOuter, startAngle);
	var p3 = polarToCartesian(cx, cy, rInner, startAngle);
	var p4 = polarToCartesian(cx, cy, rInner, endAngle);
	var large = (endAngle - startAngle) > 180 ? 1 : 0;
	return [
		'M', p1.x.toFixed(2), p1.y.toFixed(2),
		'A', rOuter, rOuter, 0, large, 0, p2.x.toFixed(2), p2.y.toFixed(2),
		'L', p3.x.toFixed(2), p3.y.toFixed(2),
		'A', rInner, rInner, 0, large, 1, p4.x.toFixed(2), p4.y.toFixed(2),
		'Z'
	].join(' ');
}

function renderPieCard(opts) {
	// opts: { title, subtitle, rows: [{name, val}], fmtVal, emptyText, pctMode }
	var rawRows = (opts.rows || []).filter(function(r) { return r && r.val > 0; });
	rawRows.sort(function(a, b) { return b.val - a.val; });

	var total = rawRows.reduce(function(acc, r) { return acc + r.val; }, 0);
	var slices = rawRows.slice(0, 10);
	if (rawRows.length > 10) {
		var rest = rawRows.slice(10).reduce(function(acc, r) { return acc + r.val; }, 0);
		if (rest > 0) slices.push({ name: '其他应用', val: rest, isOther: true });
	}

	// 数值 / 百分比 显示模式（点击右上角按钮切换）
	var showPct = opts.pctMode === true;
	var toggleBtn = E('button', {
		type: 'button',
		style: 'font-size:11.5px;padding:2px 9px;border-radius:999px;border:1px solid #cbd5e1;background:#f8fafc;color:#475569;cursor:pointer;line-height:1.6;white-space:nowrap;',
		title: '切换 数值 / 百分比 显示'
	}, showPct ? '显示数值' : '百分比');

	var card = E('div', {
		class: 'fw-card fw-pie-card',
		style: 'flex:1 1 420px;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;min-width:0;'
	}, [
		E('div', { style: 'display:flex;justify-content:space-between;align-items:baseline;margin-bottom:12px;gap:8px;flex-wrap:wrap;' }, [
			E('h4', { style: 'margin:0;font-size:15px;font-weight:700;color:#0f172a;' }, opts.title || ''),
			E('div', { style: 'display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:flex-end;' }, [
				E('span', { style: 'font-size:12px;color:#64748b;' }, opts.subtitle || ''),
				toggleBtn
			])
		])
	]);

	if (!total || !slices.length) {
		card.appendChild(E('div', { style: 'padding:36px 0;text-align:center;color:#94a3b8;font-size:13px;' }, opts.emptyText || '暂无统计数据'));
		return card;
	}

	var bodyWrap = E('div');

	function draw() {
		bodyWrap.innerHTML = '';
		toggleBtn.textContent = showPct ? '显示数值' : '百分比';

		var centerTop = svgEl('text', { x: '105', y: '99', 'text-anchor': 'middle', fill: '#64748b', 'font-size': '11.5' }, ['总计']);
		var centerVal = svgEl('text', { x: '105', y: '119', 'text-anchor': 'middle', fill: '#0f172a', 'font-size': '14.5', 'font-weight': '700' }, [showPct ? '100%' : opts.fmtVal(total)]);

		var svg = svgEl('svg', { class: 'fw-pie-svg', viewBox: '0 0 210 210', width: '270', height: '270', style: 'flex:none;display:block;' });
		var curAngle = 0;

		slices.forEach(function(s, idx) {
			var pct = (s.val * 100) / total;
			var sweep = Math.max(1.2, (s.val / total) * 360);
			var endAngle = idx === slices.length - 1 ? 360 : Math.min(360, curAngle + sweep);
			var color = (s.name === '未识别') ? '#ef4444' : PIE_COLORS[idx % PIE_COLORS.length];
			var path = svgEl('path', {
				d: donutArcPath(105, 105, 88, 54, curAngle, endAngle),
				fill: color,
				stroke: '#ffffff',
				'stroke-width': '1.8',
				style: 'cursor:pointer;transition:opacity .18s,transform .18s;transform-origin:105px 105px;'
			});
			path.addEventListener('mouseenter', function() {
				path.style.transform = 'scale(1.04)';
				centerTop.textContent = s.name.length > 9 ? s.name.slice(0, 9) + '…' : s.name;
				centerVal.textContent = showPct ? pct.toFixed(1) + '%' : opts.fmtVal(s.val) + ' (' + pct.toFixed(1) + '%)';
			});
			path.addEventListener('mouseleave', function() {
				path.style.transform = 'scale(1)';
				centerTop.textContent = '总计';
				centerVal.textContent = showPct ? '100%' : opts.fmtVal(total);
			});
			svg.appendChild(path);
			curAngle = endAngle;
		});

		svg.appendChild(centerTop);
		svg.appendChild(centerVal);

		var legend = E('div', { class: 'fw-pie-legend', style: 'flex:1 1 190px;min-width:0;max-height:272px;overflow:auto;display:flex;flex-direction:column;gap:7px;padding-right:4px;' },
			slices.map(function(s, idx) {
				var pct = (s.val * 100) / total;
				var color = (s.name === '未识别') ? '#ef4444' : PIE_COLORS[idx % PIE_COLORS.length];
				return E('div', { style: 'display:flex;align-items:center;gap:7px;font-size:12.5px;min-width:0;' }, [
					E('span', { style: 'width:9px;height:9px;border-radius:50%;background:' + color + ';flex:none;' }),
					s.isOther ? E('span', { style: 'width:20px;height:20px;display:inline-block;flex:none;' }) : appIcon(s.name, 20),
					E('span', { style: 'flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#1e293b;font-weight:500;' }, s.name),
					showPct
						? E('span', { style: 'min-width:52px;text-align:right;font-weight:600;color:#0f172a;font-variant-numeric:tabular-nums;' }, pct.toFixed(1) + '%')
						: E('span', { style: 'color:#475569;font-variant-numeric:tabular-nums;white-space:nowrap;' }, opts.fmtVal(s.val)),
					showPct
						? E('span', { style: 'color:#94a3b8;font-size:11px;font-variant-numeric:tabular-nums;white-space:nowrap;' }, opts.fmtVal(s.val))
						: E('span', { style: 'min-width:44px;text-align:right;font-weight:600;color:#0f172a;font-variant-numeric:tabular-nums;' }, pct.toFixed(1) + '%')
				]);
			})
		);

		bodyWrap.appendChild(E('div', { class: 'fw-pie-inner', style: 'display:flex;flex-wrap:wrap;align-items:center;gap:16px;' }, [svg, legend]));
	}

	toggleBtn.addEventListener('click', function() {
		showPct = !showPct;
		if (typeof opts.onToggle === 'function') opts.onToggle(showPct);
		draw();
	});

	draw();
	card.appendChild(bodyWrap);
	return card;
}

function renderDualDonutCard(opts) {
	// 一张卡里并排两张环形图（时长 / 流量），不带数值切换按钮，右侧留白
	var blocks = (opts && opts.blocks) || [];
	var card = E('div', {
		class: 'fw-dual-card',
		style: 'flex:1 1 640px;min-width:0;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px;margin-top:14px;'
	});
	var body = E('div', { class: 'fw-dual-body', style: 'display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;align-items:start;' });
	card.appendChild(body);

	function buildBlock(b) {
		var wrap = E('div', { class: 'fw-dual-block', style: 'min-width:0;' });
		wrap.appendChild(E('div', { style: 'display:flex;justify-content:space-between;align-items:center;gap:8px;height:32px;margin-bottom:10px;overflow:hidden;' }, [
			E('div', { style: 'font-size:14px;font-weight:700;color:#0f172a;line-height:32px;white-space:nowrap;' }, b.label || ''),
			b.rightNode || ''
		]));

		var rawRows = (b.rows || []).filter(function(r) { return r && r.val > 0; });
		rawRows.sort(function(x, y) { return y.val - x.val; });
		var total = rawRows.reduce(function(acc, r) { return acc + r.val; }, 0);
		if (!total) {
			wrap.appendChild(E('div', { style: 'padding:30px 0;text-align:center;color:#94a3b8;font-size:13px;' }, b.emptyText || '暂无统计数据'));
			return wrap;
		}
		var maxN = (b.maxSlices === undefined) ? 10 : b.maxSlices;
		// 「未识别」必须单独可见：先摘出来，不参与「其他应用」合并，也不会被 Top-N 截掉
		var unkRow = null;
		var rest0 = [];
		rawRows.forEach(function(r) {
			if (r.name === '未识别' && unkRow === null) unkRow = r;
			else rest0.push(r);
		});
		var slices = (maxN <= 0) ? rest0.slice() : rest0.slice(0, maxN);
		if (maxN > 0 && rest0.length > maxN) {
			var rest = rest0.slice(maxN).reduce(function(acc, r) { return acc + r.val; }, 0);
			if (rest > 0) slices.push({ name: '其他应用', val: rest, isOther: true });
		}
		if (unkRow) slices.push(unkRow);

		var cLabel = b.centerLabel || '总计';
		var cValue = b.centerValue !== undefined ? String(b.centerValue) : b.fmtVal(total);
		var centerTop = svgEl('text', { x: '105', y: '99', 'text-anchor': 'middle', fill: '#64748b', 'font-size': '11.5' }, [cLabel]);
		var centerVal = svgEl('text', { x: '105', y: '119', 'text-anchor': 'middle', fill: '#0f172a', 'font-size': '14.5', 'font-weight': '700' }, [cValue]);
		var svg = svgEl('svg', { class: 'fw-dual-svg', viewBox: '0 0 210 210', width: '190', height: '190', style: 'flex:none;display:block;' });
		var curAngle = 0;
		slices.forEach(function(s, idx) {
			var pct = (s.val * 100) / total;
			var sweep = (s.val / total) * 360;
			var endAngle = Math.min(360, curAngle + sweep);
			var color = (s.name === '未识别') ? '#ef4444' : (idx < PIE_COLORS.length ? PIE_COLORS[idx] : 'hsl(' + Math.round((idx * 137.508) % 360) + ',62%,52%)');
			var path = svgEl('path', {
				d: donutArcPath(105, 105, 88, 54, curAngle, endAngle),
				fill: color,
				stroke: '#ffffff',
				'stroke-width': '1.8',
				style: 'cursor:pointer;transition:opacity .18s,transform .18s;transform-origin:105px 105px;'
			});
			path.addEventListener('mouseenter', function() {
				path.style.transform = 'scale(1.04)';
				centerTop.textContent = s.name.length > 9 ? s.name.slice(0, 9) + '…' : s.name;
				centerVal.textContent = b.fmtVal(s.val) + ' (' + pct.toFixed(1) + '%)';
			});
			path.addEventListener('mouseleave', function() {
				path.style.transform = 'scale(1)';
				centerTop.textContent = cLabel;
				centerVal.textContent = cValue;
			});
			svg.appendChild(path);
			curAngle = endAngle;
		});
		svg.appendChild(centerTop);
		svg.appendChild(centerVal);

		var legend = E('div', { class: 'fw-dual-legend', style: 'flex:1 1 135px;min-width:0;max-height:200px;overflow:auto;display:flex;flex-direction:column;gap:5px;padding-right:3px;' },
			slices.map(function(s, idx) {
				var pct = (s.val * 100) / total;
				var color = (s.name === '未识别') ? '#ef4444' : (idx < PIE_COLORS.length ? PIE_COLORS[idx] : 'hsl(' + Math.round((idx * 137.508) % 360) + ',62%,52%)');
				return E('div', { style: 'display:flex;align-items:center;gap:5px;font-size:11.5px;min-width:0;' }, [
					E('span', { style: 'width:8px;height:8px;border-radius:50%;background:' + color + ';flex:none;' }),
					s.isOther ? E('span', { style: 'width:16px;height:16px;display:inline-block;flex:none;' }) : appIcon(s.name, 16),
					E('span', { style: 'flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#1e293b;font-weight:500;', title: s.name + ' · ' + b.fmtVal(s.val) }, s.name),
					E('span', { style: 'min-width:38px;text-align:right;font-weight:600;color:#0f172a;font-variant-numeric:tabular-nums;flex:none;' }, pct < 0.1 && pct > 0 ? '<0.1%' : pct.toFixed(1) + '%'),
					b.hideVal ? '' : E('span', { style: 'color:#64748b;font-size:11px;font-variant-numeric:tabular-nums;white-space:nowrap;text-align:right;flex:none;' }, b.fmtVal(s.val))
				]);
			})
		);

		wrap.appendChild(E('div', { class: 'fw-dual-inner', style: 'display:flex;align-items:center;gap:12px;' }, [svg, legend]));
		return wrap;
	}

	blocks.forEach(function(b) { body.appendChild(buildBlock(b)); });

	return card;
}

return baseclass.extend({
	appIcon: appIcon,
	renderPieCard: renderPieCard,
	renderDualDonutCard: renderDualDonutCard
});
