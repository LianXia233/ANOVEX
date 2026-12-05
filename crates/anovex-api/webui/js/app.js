/* ANOVEX WebUI — shell, router and dashboard (aligned with the desktop
 * client: status card with flower FAB, speed cards with peak/total/chart,
 * outbound-mode segments, takeover tiles, profile/service/memory cards,
 * live connections table and proxy groups). */
(function () {
  'use strict';

  const api = window.ANOVEXAPI;
  const comm = window.ANOVEXComm;
  const cfg = window.ANOVEXConfig;
  const ui = window.ANOVEXUI;
  const views = window.ANOVEXViews;
  const icon = window.ANOVEXIcons.svg;
  const flower = window.ANOVEXIcons.flower;

  const viewRoot = document.getElementById('view-root');
  const pageTitle = document.getElementById('page-title');
  const pageSub = document.getElementById('page-sub');
  const headerTraffic = document.getElementById('header-traffic');
  const miniUp = document.getElementById('mini-up');
  const miniDown = document.getElementById('mini-down');

  // The communication layer owns the only copy of shared state.
  const state = comm.state;

  const NAV = [
    { id: 'dashboard', label: '仪表盘', glyph: 'dashboard' },
    { id: 'proxies', label: '代理', glyph: 'proxies' },
    { id: 'profiles', label: '配置', glyph: 'profiles' },
    { id: 'requests', label: '连接', glyph: 'requests' },
    { id: 'tools', label: '工具', glyph: 'tools' }
  ];

  const META = {
    dashboard: '仪表盘', proxies: '代理', profiles: '配置', requests: '连接',
    tools: '工具', dns: 'DNS 查询', dnsEngine: 'DNS 引擎', logs: '日志', rules: '规则', settings: '设置',
    backup: '备份与恢复', mixin: '配置混入', acl: '访问控制', dnsAdvanced: 'DNS 进阶',
    dnsNative: 'DNS 原生配置', kernelAdvanced: '内核参数', warp: 'Cloudflare WARP'
  };

  let current = 'dashboard';
  let mountToken = 0;
  let dashboardNode = null;
  let dashboardUnsubs = [];
  let viewTeardown = [];

  /* ------------------------------------------------------------- utilities */

  function isMobile() { return window.innerWidth < 860; }

  /* Every core start/stop entry point (side rail, header button, dashboard
   * FAB) shares this lock and the same busy feedback, so repeated clicks
   * cannot queue parallel service calls. */
  let coreBusy = false;
  function setCoreBusy(busy) {
    if (coreBusy === busy) return;
    coreBusy = busy;
    [document.getElementById('rail-status'), document.getElementById('core-status'),
      dashboardNode && ui.$('[data-act="toggle"]', dashboardNode)].forEach(function (button) {
      if (!button) return;
      button.disabled = busy;
      button.classList.toggle('is-busy', busy);
      if (busy) {
        button.setAttribute('aria-busy', 'true');
        button.setAttribute('aria-label', '正在处理…');
        button.setAttribute('title', '正在处理…');
      } else {
        button.removeAttribute('aria-busy');
      }
    });
    const railStatus = document.getElementById('rail-status');
    if (!busy && railStatus) railStatus.setAttribute('aria-label', '核心状态');
    if (!busy && state.status) {
      updateChrome(state.status);
      if (current === 'dashboard' && dashboardNode) updateDashboard(state.status);
    }
  }

  function buildNav() {
    const side = document.getElementById('rail-nav');
    const bottom = document.getElementById('bottom-nav');
    side.innerHTML = NAV.map(function (item) {
      return '<button class="rail-item" data-view="' + item.id + '" type="button" title="' + item.label + '">' +
        '<span class="rail-glyph" data-icon="' + item.glyph + '"></span><span class="rail-label">' + item.label + '</span></button>';
    }).join('');
    const mobile = NAV.filter(function (item) { return item.id !== 'requests'; });
    bottom.innerHTML = '<span class="nav-slider" aria-hidden="true"></span>' + mobile.map(function (item) {
      return '<button class="bottom-item" data-view="' + item.id + '" type="button">' +
        '<span class="nav-glyph" data-icon="' + item.glyph + '"></span>' +
        '<span class="nav-label">' + item.label + '</span></button>';
    }).join('');
    window.ANOVEXIcons.mount(side);
    window.ANOVEXIcons.mount(bottom);
    ui.$$('[data-view]').forEach(function (button) {
      button.addEventListener('click', function () {
        const next = button.getAttribute('data-view');
        if (window.location.hash === '#/' + next) navigate(next);
        else window.location.hash = '#/' + next;
      });
    });
  }

  function paintNav(name) {
    const root = ['dns', 'dnsEngine', 'logs', 'rules', 'settings', 'backup', 'mixin', 'acl', 'dnsAdvanced', 'dnsNative', 'kernelAdvanced', 'warp'].indexOf(name) >= 0 ? 'tools' : name;
    ui.$$('.rail-item,.bottom-item').forEach(function (button) {
      button.classList.toggle('is-active', button.getAttribute('data-view') === root);
    });
    positionSlider(root);
  }

  /* Move the pill highlight under the active tab with a sliding transition. */
  function positionSlider(name) {
    const bottom = document.getElementById('bottom-nav');
    const slider = bottom && ui.$('.nav-slider', bottom);
    const active = bottom && ui.$('.bottom-item.is-active', bottom);
    if (!slider || !active || !isMobile()) return;
    const offset = active.offsetLeft + (active.offsetWidth - slider.offsetWidth) / 2;
    slider.style.transform = 'translateX(' + offset + 'px)';
  }

  /* Theme is a 3-state preference: light / dark / auto (follow the OS).
   * `data-theme` always carries the resolved palette so the CSS stays a plain
   * two-branch switch; the preference itself is persisted and shown on the
   * buttons (header + rail) and in the settings segmented control. */
  const THEME_MODES = ['light', 'dark', 'auto'];
  const THEME_LABEL = { light: '亮色', dark: '暗色', auto: '自动' };
  const THEME_GLYPH = { light: 'sun', dark: 'theme', auto: 'auto' };
  let themeMedia = null;

  function themePref() {
    const pref = cfg.theme;
    return THEME_MODES.indexOf(pref) >= 0 ? pref : 'light';
  }

  function resolveTheme(pref) {
    if (pref !== 'auto') return pref;
    try {
      return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    } catch (error) { return 'light'; }
  }

  function onSystemTheme() {
    if (themePref() !== 'auto') return;
    paintTheme(themePref(), true);
  }

  function watchAutoTheme() {
    if (themeMedia) {
      if (themeMedia.removeEventListener) themeMedia.removeEventListener('change', onSystemTheme);
      themeMedia = null;
    }
    if (themePref() !== 'auto' || !window.matchMedia) return;
    themeMedia = window.matchMedia('(prefers-color-scheme: dark)');
    if (themeMedia.addEventListener) themeMedia.addEventListener('change', onSystemTheme);
  }

  function paintTheme(pref, silent) {
    const resolved = resolveTheme(pref);
    document.documentElement.setAttribute('data-theme', resolved);
    document.documentElement.setAttribute('data-theme-pref', pref);
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', resolved === 'dark' ? '#0b0b0d' : '#eef0f3');
    const head = document.getElementById('theme-cycle');
    if (head) {
      head.setAttribute('data-icon', THEME_GLYPH[pref]);
      head.innerHTML = icon(THEME_GLYPH[pref]);
      head.setAttribute('aria-label', '主题：' + THEME_LABEL[pref] + '，点击切换');
      head.setAttribute('title', '主题：' + THEME_LABEL[pref] + ' · 点击切换');
    }
    const rail = document.getElementById('rail-theme');
    if (rail) {
      rail.setAttribute('data-icon', THEME_GLYPH[pref]);
      rail.innerHTML = icon(THEME_GLYPH[pref], 20);
      rail.setAttribute('aria-label', '切换主题（当前：' + THEME_LABEL[pref] + '）');
      rail.setAttribute('title', '当前主题：' + THEME_LABEL[pref]);
    }
    state.themePref = pref;
    if (!silent) {
      try {
        document.dispatchEvent(new CustomEvent('anovex:theme', { detail: pref }));
      } catch (error) { /* older engines */ }
    }
  }

  function applyTheme(theme) {
    const pref = THEME_MODES.indexOf(theme) >= 0 ? theme : themePref();
    cfg.theme = pref;
    try { window.localStorage.setItem('anovex.theme', pref); } catch (error) { /* ignore */ }
    paintTheme(pref);
    watchAutoTheme();
  }

  function setTheme(theme) { applyTheme(theme); }

  function cycleTheme() {
    const index = THEME_MODES.indexOf(themePref());
    applyTheme(THEME_MODES[(index + 1) % THEME_MODES.length]);
  }

  function modeLabel(mode) {
    return mode === 'global' ? '全局' : mode === 'direct' ? '直连' : '规则';
  }

  function subtitleFor(status) {
    if (!status) return '正在连接后端…';
    if (!status.running) return '内核已停止 · 功能保持可用';
    return '运行中 · ' + ui.duration(status.uptime) + ' · ' + modeLabel(status.mode) + '模式';
  }

  function updateChrome(status) {
    state.status = status;
    state.offline = false;
    const sideStatus = document.getElementById('rail-status');
    if (sideStatus) {
      sideStatus.classList.toggle('is-ok', !!status.running);
      sideStatus.classList.toggle('is-off', !status.running);
      sideStatus.innerHTML = status.running
        ? window.ANOVEXIcons.statusPulse()
        : icon('stop', 20);
      sideStatus.setAttribute('title', status.running ? '内核运行中 · 点击停止' : '内核已停止 · 点击启动');
    }
    const version = document.querySelector('.rail-version');
    if (version) version.textContent = 'v' + (status.version || '—');
    if (current === 'dashboard') setHeader(META.dashboard, subtitleFor(status));
    const button = document.getElementById('core-status');
    button.className = 'round-action ' + (status.running ? 'is-ok' : 'is-warn') + (coreBusy ? ' is-busy' : '');
    button.innerHTML = icon(status.running ? 'check' : 'refresh');
    button.setAttribute('aria-label', status.running ? '内核运行中' : '内核已停止');
    button.setAttribute('title', status.running ? '内核运行中' : '内核已停止');
    const traffic = status.traffic || {};
    headerTraffic.innerHTML =
      '<span class="traffic-up">' + icon('arrowUp', 14) + '<b>' + ui.rate(traffic.upRate || 0) + '</b></span>' +
      '<span class="traffic-down">' + icon('arrowDown', 14) + '<b>' + ui.rate(traffic.downRate || 0) + '</b></span>';
    if (miniUp) miniUp.textContent = ui.rate(traffic.upRate || 0);
    if (miniDown) miniDown.textContent = ui.rate(traffic.downRate || 0);
  }

  function markOffline(error) {
    /* A 401 is a wrong/missing key, not a dead backend: the API client has
     * already re-asked for the key, so never label it "后端不可达" here. */
    if (error && error.status === 401) {
      ui.toast('密钥错误，请重新输入 WebUI 登录密钥', 'error');
      return;
    }
    if (state.offline) return;
    state.offline = true;
    ui.toast('后端不可达: ' + (error && error.message ? error.message : '网络错误'), 'error');
  }

  /// Force a REST refresh; the status subscription below paints the UI.
  async function refreshStatus() {
    try {
      return await comm.refresh('status', { force: true });
    } catch (error) {
      markOffline(error);
      throw error;
    }
  }

  function paintLive(info) {
    const dot = document.getElementById('live-dot');
    if (!dot) return;
    let tone = 'off';
    if (info.connected) tone = 'live';
    else if (info.transport === 'reconnecting') tone = 'wait';
    else if (info.transport === 'mock') tone = 'mock';
    dot.className = 'live-dot is-' + tone;
    dot.title = info.connected
      ? '实时通道已连接 · 序号 ' + info.lastSequence
      : info.transport === 'reconnecting'
        ? '实时通道断开，正在重连…'
        : info.transport === 'mock'
          ? '演示数据（未连接后端）'
          : '轮询模式（REST 回退）';
  }

  const notifiedTaskIds = new Set();
  function notifyTaskFailures(tasks) {
    if (!tasks || !tasks.length) return;
    tasks.forEach(function (task) {
      if (!task || task.state !== 'failed' || !task.id || notifiedTaskIds.has(task.id)) return;
      notifiedTaskIds.add(task.id);
      ui.toast((task.label || '任务') + '失败: ' + (task.error || '未知错误'), 'error');
    });
  }

  /* -------------------------------------------------------------- dashboard */

  function statusCard(status) {
    const running = !!status.running;
    const quality = status.quality || {};
    const knownIp = status.outboundIp && status.outboundIp !== '—';
    const info = status.ipInfo || {};
    const locationText = [info.country || '', info.city || ''].filter(Boolean).join(' · ');
    // IP 资料: owner (isp/org, backend-localized when possible) + ASN; fall
    // back to the region line when no owner is known, never "未知" while an
    // IP is on screen.
    const ownerSource = [info.isp || '', info.org || '', status.organization || '']
      .filter(function (s) { return s && s !== '未知' && s !== '查询失败'; })[0] || '';
    const ipOwnerText = ownerSource
      ? [ownerSource, info.asn || ''].filter(Boolean).join(' · ')
      : (locationText || '—');
    const ipOwnerTitle = [ownerSource, info.asn || '', locationText].filter(Boolean).join(' · ');
    return '<section class="card status-card span-2' + (running ? ' is-running' : '') + '" data-role="status">' +
      '<div class="status-inner">' +
        '<div class="status-main">' +
          '<div class="status-head">' +
            '<span class="glyph">' + window.ANOVEXIcons.statusPulse() + '</span>' +
            '<span class="card-title">状态</span>' +
            '<span class="chip ' + (running ? 'is-ok' : '') + '" data-role="state-chip">' +
              (running ? '<i class="chip-dot"></i>运行中' : '<i class="chip-dot"></i>已停止') + '</span>' +
          '</div>' +
          '<div class="status-ip-row">' +
            '<button class="country-badge" data-act="refresh-ip" type="button" aria-label="刷新 IP 归属地" title="点击刷新 IP 归属地">' +
              flower(52, 'flower-mask') +
              '<span class="country-code" data-role="country">' + ui.esc((status.countryCode || '--').toUpperCase()) + '</span>' +
            '</button>' +
            '<div class="ip-stack">' +
              '<button class="ip-text" data-role="ip" type="button" title="复制出口 IP">' +
                (knownIp ? ui.esc(status.outboundIp) : '<span class="sk-line" style="width:220px"></span>') + '</button>' +
              '<div class="ip6" data-role="ip6"' + (status.outboundIp6 ? '' : ' style="display:none"') + '>' +
                (status.outboundIp6 ? 'IPv6 ' + ui.esc(status.outboundIp6) : '') + '</div>' +
              '<div class="ip-chips">' +
                '<span class="chip">' + ui.esc(quality.type || '直连') + '</span>' +
                '<span class="chip ' + (quality.level === '干净' || quality.level === '质量优' ? 'is-ok' : 'is-warn') + '" data-role="quality">' +
                  ui.esc(quality.level || '检测中') + '</span>' +
                (locationText ? '<span class="chip chip-plain" data-role="location">' + ui.esc(locationText) + '</span>' : '<span class="chip chip-plain" data-role="location" style="display:none"></span>') +
              '</div>' +
            '</div>' +
          '</div>' +
          '<div class="status-cells">' +
            '<div class="status-cell"><div class="status-cell-label">运行时长</div>' +
              '<div class="status-cell-value" data-role="uptime">' + (running ? ui.duration(status.uptime) : '—') + '</div></div>' +
            '<div class="status-cell"><div class="status-cell-label">IP 资料</div>' +
              '<button class="status-cell-value is-muted" data-role="org" data-act="ip-detail" type="button" ' +
                'title="' + ui.esc(ipOwnerTitle) + '（点击查看完整资料）">' +
                ui.esc(ipOwnerText) + '</button></div>' +
          '</div>' +
        '</div>' +
        '<button class="start-toggle' + (running ? ' is-running' : '') + '" data-act="toggle" data-state="' + (running ? '1' : '0') + '" type="button" ' +
          'aria-label="' + (running ? '停止内核' : '启动内核') + '" title="' + (running ? '停止内核' : '启动内核') + '">' +
          flower(90, 'flower-bg', true) + '<span class="start-glyph">' + window.ANOVEXIcons.fabGlyph(running) + '</span></button>' +
      '</div>' +
    '</section>';
  }

  /* IP 资料详情：对齐 flclash 的 KV 展示，字段全部来自内核真实探测，
   * 不在前端硬编码任何 IP / 地区 / ASN。 */
  const REGION_NAMES = {
    CN: '中国', HK: '中国香港', TW: '中国台湾', MO: '中国澳门',
    US: '美国', JP: '日本', SG: '新加坡', KR: '韩国', GB: '英国',
    DE: '德国', FR: '法国', CA: '加拿大', AU: '澳大利亚', IN: '印度'
  };
  const AIRPORT_NAMES = {
    LAX: '洛杉矶', SFO: '旧金山', HKG: '中国香港', NRT: '东京',
    SIN: '新加坡', ICN: '首尔', FRA: '法兰克福', LHR: '伦敦', CDG: '巴黎'
  };
  const TRACE_LABELS = {
    ip: '出口 IP', loc: '地区代码', colo: '边缘节点', http: 'HTTP 版本',
    fl: '请求标志', h: '目标主机', ts: '探测时间', visit_scheme: '访问协议',
    uag: '客户端标识', useragent: '客户端标识', sliver: '节点细分',
    sloc: '边缘位置', tls: 'TLS 版本', sni: 'SNI 状态', warp: 'WARP 状态',
    gateway: '网关模式', rbi: '区域限制', kex: '密钥交换'
  };
  function kvRow(label, value) {
    return '<div class="settings-row"><div class="row-copy"><div class="row-title is-file">' +
      ui.esc(label) + '</div><div class="row-desc">' + ui.esc(value || '—') + '</div></div></div>';
  }
  function showIpDetail() {
    const status = state.status || {};
    const info = status.ipInfo || {};
    const quality = status.quality || {};
    const cc = info.countryCode || info.country_code || info.country || '';
    const region = REGION_NAMES[String(cc).toUpperCase()] || cc || '—';
    const colo = info.colo || '';
    const coloText = colo ? colo + (AIRPORT_NAMES[colo] ? '（' + AIRPORT_NAMES[colo] + '）' : '') : '—';
    const rows = [
      kvRow('IPv4', status.outboundIp || info.ip || '—'),
      kvRow('IPv6', status.outboundIp6 || info.ip6 || '—'),
      kvRow('地区', [region, info.city].filter(Boolean).join(' · ') || '—'),
      kvRow('Quality', [quality.type, quality.level].filter(Boolean).join(' · ') || '—'),
      kvRow('ISP', info.isp || '—'),
      kvRow('组织', info.org || '—'),
      kvRow('ASN', info.asn || '—'),
      kvRow('CF 边缘节点', coloText),
      kvRow('代理标记', info.hosting === true || info.proxy === true ? '是' : '否')
    ].join('');
    const trace = info.cfTrace || info.cf_trace || [];
    const traceRows = Array.isArray(trace) && trace.length
      ? trace.map(function (t) {
          const key = TRACE_LABELS[t.key] || t.key;
          return kvRow(key, t.value);
        }).join('')
      : '';
    const html = rows +
      (traceRows ? '<div class="sheet-note" style="margin:12px 0 4px">Cloudflare Trace（真实探测）</div>' + traceRows : '') +
      '<p class="sheet-note">以上字段由内核多源出口探测实时生成，未使用任何硬编码值。</p>' +
      '<div class="sheet-actions"><button class="btn" data-cancel type="button">关闭</button>' +
      '<button class="btn is-primary" data-refresh type="button">刷新 IP 信息</button></div>';
    ui.openSheet('IP 资料', html, function (body, close) {
      ui.$('[data-cancel]', body).addEventListener('click', close);
      const refresh = ui.$('[data-refresh]', body);
      if (refresh) refresh.addEventListener('click', function () {
        refresh.disabled = true;
        api.refreshIpInfo ? api.refreshIpInfo().then(function () {
          return refreshStatus();
        }).then(function () {
          close(); ui.toast('IP 资料已刷新', 'ok');
        }).catch(function (error) { ui.toast('刷新失败: ' + error.message, 'error'); refresh.disabled = false; })
        : (close(), ui.toast('当前内核版本不支持主动刷新', 'error'));
      });
    });
  }

  function speedCard(direction, status) {
    const up = direction === 'up';
    const traffic = status.traffic || {};
    const value = ui.splitBytes(up ? traffic.upRate : traffic.downRate);
    const peak = up ? traffic.peakUp : traffic.peakDown;
    const total = up ? traffic.totalUp : traffic.totalDown;
    return '<section class="card speed-card" data-role="speed-' + direction + '">' +
      '<div class="speed-head">' +
        '<span class="speed-label">' + icon(up ? 'arrowUp' : 'arrowDown', 16) + '<span>' + (up ? '上传' : '下载') + '</span></span>' +
        '<span class="peak" data-role="peak">峰值 ' + ui.rate(peak || 0) + '</span>' +
      '</div>' +
      '<div class="speed-figure"><span class="speed-value" data-role="value">' + value.value + '</span>' +
        '<span class="speed-unit" data-role="unit">' + value.unit + '/s</span></div>' +
      '<div class="speed-total" data-role="total">累计 ' + ui.bytes(total || 0) + '</div>' +
      '<div class="speed-chart ' + (up ? 'is-up' : 'is-down') + '" data-role="chart"></div>' +
    '</section>';
  }

  function mobileSpeedCard(status) {
    const traffic = status.traffic || {};
    function tile(up) {
      const value = ui.splitBytes(up ? traffic.upRate : traffic.downRate);
      return '<div class="speed-tile">' +
        '<span class="speed-label">' + icon(up ? 'arrowUp' : 'arrowDown', 16) + '<span>' + (up ? '上传' : '下载') + '</span></span>' +
        '<div class="speed-figure"><span class="speed-value" data-role="m-' + (up ? 'up' : 'down') + '">' + value.value + '</span>' +
          '<span class="speed-unit" data-role="m-unit-' + (up ? 'up' : 'down') + '">' + value.unit + '/s</span></div>' +
        '<div class="speed-total" data-role="m-total-' + (up ? 'up' : 'down') + '">累计 ' + ui.bytes(up ? traffic.totalUp : traffic.totalDown) + '</div>' +
        '<div class="speed-chart ' + (up ? 'is-up' : 'is-down') + '" data-role="m-chart-' + (up ? 'up' : 'down') + '"></div>' +
      '</div>';
    }
    return '<section class="card"><div class="card-head"><span class="glyph" data-icon="speed"></span>' +
      '<span class="card-title">网络速度</span></div>' +
      '<div class="speed-tiles">' + tile(true) + tile(false) + '</div></section>';
  }

  function modeBar(status) {
    const modes = [
      ['rule', '规则', 'split'],
      ['global', '全局', 'proxies'],
      ['direct', '直连', 'target']
    ];
    return '<section class="card mode-bar span-2" data-role="mode-bar">' +
      '<span class="mode-title">' + icon('split', 18) + '<span>出站模式</span></span>' +
      '<div class="segmented" data-role="mode">' + modes.map(function (item) {
        return '<button class="segment' + (status.mode === item[0] ? ' is-active' : '') + '" data-mode="' + item[0] + '" type="button">' +
          '<span class="seg-icon" data-icon="' + item[2] + '"></span><span>' + item[1] + '</span></button>';
      }).join('') + '</div>' +
    '</section>';
  }

  function takeoverTile(kind, status) {
    const system = kind === 'systemProxy';
    const on = system ? !!(status.proxyEnabled || status.systemProxy) : !!status.tun;
    const subText = system
      ? (on ? ('已启用 · ' + ui.esc(status.transparentMode || 'redirect')) : ('端口 ' + ui.esc(status.mixedPort || '—') + ' · 未接管'))
      : (on ? '已接管全局流量' : '未启用');
    return '<section class="card takeover-tile" data-role="takeover-' + kind + '">' +
      '<span class="tile-icon' + (on ? ' is-on' : '') + '" data-role="icon" data-icon="' + (system ? 'shuffle' : 'shield') + '"></span>' +
        '<span class="tile-copy"><span class="tile-title">' + (system ? '透明代理' : '虚拟网卡') + '</span>' +
        '<span class="tile-sub" data-role="sub">' + subText + '</span></span>' +
      ui.switchHtml(kind, on, system ? '透明代理' : '虚拟网卡') +
    '</section>';
  }

  function intranetCard(status) {
    const on = !!status.allowLan;
    return '<section class="card intranet-card" data-role="intranet">' +
      ui.head('内网 IP', {
        glyph: 'devices',
        end: '<button class="icon-button" data-act="copy-ip" type="button" aria-label="复制内网 IP">' + icon('copy', 16) + '</button>'
      }) +
      '<div class="ip-figure" data-role="lan-ip">' + ui.esc(status.localIp || '—') + '</div>' +
      '<div class="sub-switch">' +
        '<span class="tile-icon' + (on ? ' is-on' : '') + '" data-icon="wifi"></span>' +
          '<span class="tile-copy"><span class="tile-title">局域网代理</span>' +
          '<span class="tile-sub">' + (on ? '端口 ' + ui.esc(status.mixedPort || '—') : '已关闭') + '</span></span>' +
        ui.switchHtml('allowLan', on, '局域网代理') +
      '</div>' +
    '</section>';
  }

  function profileCard(status) {
    const profile = status.profile || {};
    const share = Number(profile.usedShare) || 0;
    return '<section class="card is-tappable" data-role="profile" data-go="profiles">' +
      ui.head('配置', {
        glyph: 'profiles',
        chevron: true,
        end: '<span class="chip">' + ui.esc(profile.proxies || 0) + ' 节点</span>'
      }) +
      '<div class="profile-name">' + ui.esc(profile.name || '未选择配置') + '</div>' +
      '<div class="profile-meta"><span>更新于 ' + ui.esc(profile.updatedAt || '—') + '</span>' +
        (profile.expireDays ? '<span>剩余 ' + ui.esc(profile.expireDays) + ' 天</span>' : '') + '</div>' +
      '<div class="profile-usage">' +
        '<div class="usage-row"><strong>' + (share * 100).toFixed(1).replace(/\.0$/, '') + '% 已用</strong>' +
          '<span>' + ui.esc(profile.used || '0 B') + ' / ' + ui.esc(profile.total || '0 B') + '</span></div>' +
        '<svg class="wave" viewBox="0 0 300 12" preserveAspectRatio="none">' + ui.wave(share, 300, 12) + '</svg>' +
      '</div>' +
    '</section>';
  }

  function serviceCard(status) {
    const services = status.services || [];
    return '<section class="card is-tappable" data-role="service" data-go="proxies">' +
      ui.head('服务状态', { glyph: 'verified', chevron: true }) +
      '<div class="service-list" data-role="service-list">' + (services.length ? services.map(function (item) {
        return '<div class="service-row">' + ui.letterTile(item.label) +
          '<span class="tile-copy"><span class="tile-title">' + ui.esc(item.label) + '</span></span>' +
          '<span class="service-value' + (item.ok ? '' : ' is-bad') + '">' +
          (item.delay ? ui.esc(item.delay) + ' ms' : '超时') + '</span></div>';
      }).join('') : '<div class="service-row"><span class="tile-copy"><span class="tile-title">内核 ' +
        (status.running ? '运行中' : '已停止') + '</span></span></div>') + '</div>' +
    '</section>';
  }

  function memoryCard(status) {
    const mem = status.memory || {};
    const sys = mem.system || {};
    const proc = mem.process || { rss: mem.app || 0, vsz: 0, threads: 0 };
    const hasSystem = (sys.total || 0) > 0;
    const percent = hasSystem ? (Number(sys.usedPercent) || 0) : 0;
    return '<section class="card is-tappable" data-role="memory">' +
      ui.head('内存信息', { glyph: 'memory', chevron: true }) +
      '<div class="memory-value' + (hasSystem ? (percent >= 85 ? ' is-bad' : percent >= 70 ? ' is-warn' : ' is-primary') : '') +
        '"><span data-role="memory-percent">' + (hasSystem ? percent + '%' : '—') +
        '</span><span class="memory-unit">系统内存</span></div>' +
      '<div class="memory-bar"><span class="memory-seg app" data-role="mem-used" style="width:' + percent + '%"></span></div>' +
      '<div class="memory-legend">' +
        '<span class="legend-item"><i class="legend-dot"></i>已用 <b data-role="mem-used-text">' + ui.bytes(sys.used || 0) + '</b></span>' +
        '<span class="legend-item"><i class="legend-dot is-free"></i>可用 <b data-role="mem-avail-text">' + ui.bytes(sys.available || 0) + '</b></span>' +
      '</div>' +
      '<div class="memory-foot">总计 <span data-role="mem-total-text">' + ui.bytes(sys.total || 0) + '</span>' +
        ' · 进程 <span data-role="mem-rss">' + ui.bytes(proc.rss || 0) + '</span></div>' +
    '</section>';
  }

  function connectionsCard(status) {
    const stats = status.stats || {};
    return '<section class="card is-flush is-tappable" data-role="connections" data-go="requests">' +
      '<div class="stat-pairs">' +
        '<span class="stat-pill is-primary"><span class="stat-count" data-role="conn-count">' + ui.count(stats.connections || 0) + '</span>' +
          '<span class="stat-label">实时连接</span></span>' +
      '</div>' +
      '<div class="table-wrap" data-role="connections-table">' + ui.empty('暂无连接', 'requests') + '</div>' +
    '</section>';
  }

  function groupsCard(status) {
    const info = status.proxyGroups || { groups: [] };
    return '<section class="card is-tappable" data-role="groups" data-go="proxies">' +
      ui.head('策略组', {
        glyph: 'layers',
        chevron: true,
        end: '<span class="chip">' + ui.esc(info.count || 0) + '</span>' +
          (info.timeout ? '<span class="chip is-warn">' + ui.esc(info.timeout) + ' 超时</span>' : '')
      }) +
      '<div class="group-list" data-role="group-list">' + (info.groups || []).slice(0, 6).map(function (group) {
        return '<div class="group-row">' + ui.letterTile(group.name) +
          '<span class="group-copy"><span class="group-name">' + ui.esc(group.name) + '</span>' +
            '<span class="group-now">' + ui.esc(group.now || '—') + '</span></span>' +
          '<span class="chip">' + ui.esc(group.count || 0) + '</span></div>';
      }).join('') + '</div>' +
    '</section>';
  }

  function dashLayout() {
    try { return JSON.parse(window.localStorage.getItem('anovex.dashcards')) || {}; }
    catch (error) { return {}; }
  }

  function applyDashLayout(node) {
    const layout = dashLayout();
    const map = {
      speed: '[data-role="speed-up"],[data-role="speed-down"],.dash-row.is-control, .card:has(>.speed-tiles)',
      mode: '[data-role="mode-bar"]',
      takeover: '[data-role="takeover-systemProxy"],[data-role="takeover-tun"]',
      intranet: '[data-role="intranet"]',
      profile: '[data-role="profile"]',
      service: '[data-role="service"]',
      memory: '[data-role="memory"]',
      tables: '[data-role="connections"],[data-role="groups"]'
    };
    Object.keys(map).forEach(function (key) {
      if (layout[key] === false) {
        ui.$$(map[key], node).forEach(function (item) { item.classList.add('is-hidden'); });
      }
    });
  }

  /* The header no longer carries the "编辑仪表盘" button (it is the theme
   * cycler now); the same sheet is opened from 设置 → 仪表盘卡片 so the
   * feature stays reachable on every screen size. */
  function openLayoutEditor() {
    const layout = dashLayout();
    const items = [
      ['speed', '网络速度'], ['mode', '出站模式'], ['takeover', '系统代理 / 虚拟网卡'],
      ['intranet', '内网 IP'], ['profile', '配置'], ['service', '服务状态'],
      ['memory', '内存信息'], ['tables', '连接与策略组']
    ];
    const live = function () { return document.querySelector('.view-root .dashboard'); };
    ui.openSheet('编辑仪表盘', '<div class="settings-card">' + items.map(function (item) {
        const on = layout[item[0]] !== false;
        return '<div class="settings-row"><div class="row-copy"><div class="row-title">' + item[1] + '</div></div>' +
          ui.switchHtml('dash-' + item[0], on, item[1]) + '</div>';
      }).join('') + '</div><p class="sheet-note">关闭的卡片将从仪表盘中隐藏,设置保存在本设备。</p>', function (body) {
        ui.$$('[data-switch]', body).forEach(function (sw) {
          sw.addEventListener('click', function () {
            const key = sw.getAttribute('data-switch').replace('dash-', '');
            const on = ui.isSwitchOn(sw);
            ui.setSwitch(sw, !on);
            const next = dashLayout();
            next[key] = !on;
            try { window.localStorage.setItem('anovex.dashcards', JSON.stringify(next)); } catch (error) { /* ignore */ }
            const dashboard = live();
            if (dashboard) applyDashLayout(dashboard);
          });
        });
    });
  }

  function bindLayoutEditor(node) {
    const button = document.getElementById('layout-edit');
    if (button) button.addEventListener('click', openLayoutEditor);
  }

  function renderDashboardShell(status) {
    const mobile = isMobile();
    const node = document.createElement('div');
    if (mobile) {
      node.className = 'dashboard is-mobile view';
      node.innerHTML = [
        statusCard(status),
        mobileSpeedCard(status),
        modeBar(status),
        takeoverTile('systemProxy', status),
        takeoverTile('tun', status),
        intranetCard(status),
        profileCard(status),
        memoryCard(status),
        groupsCard(status)
      ].join('');
    } else {
      node.className = 'dashboard view';
      node.innerHTML =
        '<div class="dash-row">' + statusCard(status) + speedCard('up', status) + speedCard('down', status) + '</div>' +
        '<div class="dash-row is-control">' + modeBar(status) + takeoverTile('systemProxy', status) + takeoverTile('tun', status) + '</div>' +
        '<div class="dash-row is-mid">' + intranetCard(status) + profileCard(status) + serviceCard(status) + memoryCard(status) + '</div>' +
        '<div class="dash-row is-tables">' + connectionsCard(status) + groupsCard(status) + '</div>';
    }
    return node;
  }

  function bindDashboard(node) {
    // The memory card advertises a chevron: open a live detail sheet instead
    // of leaving a dead affordance. Core inuse comes from the controller;
    // RSS split comes from the backend status sampler.
    const memCard = ui.$('[data-role="memory"]', node);
    if (memCard) memCard.addEventListener('click', function () {
      ui.openSheet('内存信息',
        '<div data-role="mem-body">' + ui.skeletonRows(3) + '</div>',
        function (body) {
          const paint = function (data) {
            const sys = (data && data.system) || {};
            const proc = (data && data.process) || {};
            const hasSystem = (sys.total || 0) > 0;
            const percent = hasSystem ? (Number(sys.usedPercent) || 0) : 0;
            /* 每项一个色点 + 一个色块，颜色承担语义：绿=可用、蓝=主指标、
             * 黄=需要注意、红=紧张、灰=纯信息。 */
            const row = function (title, desc, value, chipTone, dotTone) {
              return '<div class="settings-row"><div class="row-copy">' +
                '<div class="row-title"><i class="tone-dot' + (dotTone ? ' ' + dotTone : '') + '"></i>' + title + '</div>' +
                (desc ? '<div class="row-desc">' + desc + '</div>' : '') + '</div>' +
                '<span class="chip ' + (chipTone || 'chip-plain') + '">' + value + '</span></div>';
            };
            const swap = (sys.swapTotal || 0) > 0
              ? row('交换分区', '已用 / 总量', ui.bytes(sys.swapUsed || 0) + ' / ' + ui.bytes(sys.swapTotal), 'is-warn', 'is-warn')
              : row('交换分区', '本机未启用 swap', '未启用', 'chip-plain', 'is-muted');
            /* 本进程排在前面：这是 ANOVEX 自己占的资源，用户最先想知道。 */
            const html =
              '<div class="settings-group"><div class="settings-title is-process">本进程</div>' +
                '<div class="settings-card">' +
                row('常驻内存 RSS', 'anovex 实际占用的物理内存', ui.bytes(proc.rss || 0), 'is-primary', 'is-primary') +
                row('虚拟内存 VSZ', '地址空间大小，不等于真实占用', ui.bytes(proc.vsz || 0), 'chip-plain', 'is-accent') +
                row('线程数', 'Tokio 运行时工作线程', String(proc.threads || 1), 'is-ok', 'is-ok') +
                '</div></div>' +
              '<div class="settings-group"><div class="settings-title">系统内存</div>' +
                '<div class="settings-card">' +
                row('已用', '总内存减去可用（含缓存可回收部分）', hasSystem ? percent + '%' : '—',
                  hasSystem && percent >= 85 ? 'is-bad' : hasSystem && percent >= 70 ? 'is-warn' : 'is-ok',
                  hasSystem && percent >= 85 ? 'is-bad' : hasSystem && percent >= 70 ? 'is-warn' : 'is-ok') +
                row('可用', '应用可立即申请到的内存', ui.bytes(sys.available || 0), 'is-ok', 'is-ok') +
                row('总计', '物理内存', ui.bytes(sys.total || 0), 'chip-plain', 'is-muted') +
                row('空闲', '完全未被使用的内存', ui.bytes(sys.free || 0), 'chip-plain', 'is-muted') +
                row('缓存 / 缓冲', 'page cache 与块设备缓冲，可回收',
                  ui.bytes(sys.cached || 0) + ' / ' + ui.bytes(sys.buffers || 0), 'is-warn', 'is-warn') +
                swap +
                '</div></div>' +
              '<p class="sheet-note">实时读取 /proc/meminfo 与 /proc/self/status；' +
                '路由器内存长期高于 85% 时建议减少规则集或连接数。</p>';
            body.innerHTML = html;
          };
          body.innerHTML = '<div class="settings-card"><div class="settings-row"><div class="row-copy">' +
            '<div class="row-desc">读取中…</div></div></div></div>';
          api.memory().then(paint).catch(function () {
            body.innerHTML = '<p class="sheet-note">内存接口不可用（内核未运行或该版本不支持）。</p>';
          });
        });
    });

    ui.$$('[data-mode]', node).forEach(function (button) {
      button.addEventListener('click', function () {
        if (button.disabled) return;
        const mode = button.getAttribute('data-mode');
        if (state.status && state.status.mode === mode) return;
        const previous = state.status && state.status.mode;
        const segments = ui.$$('[data-mode]', node);
        segments.forEach(function (item) { item.disabled = true; });
        segments.forEach(function (item) { item.classList.toggle('is-active', item === button); });
        api.saveConfig({ mode: mode })
          .then(function () {
            ui.toast('已切换到' + modeLabel(mode) + '模式', 'ok');
            return refreshStatus().catch(function () {});
          })
          .catch(function (error) {
            segments.forEach(function (item) {
              item.classList.toggle('is-active', item.getAttribute('data-mode') === previous);
            });
            ui.toast('切换失败: ' + error.message, 'error');
          })
          .then(function () { segments.forEach(function (item) { item.disabled = false; }); });
      });
    });

    ui.$$('[data-switch]', node).forEach(function (button) {
      button.addEventListener('click', function () {
        if (button.dataset.busy === '1') return;
        button.dataset.busy = '1';
        button.disabled = true;
        const key = button.getAttribute('data-switch');
        const on = !ui.isSwitchOn(button);
        ui.setSwitch(button, on);
        if (key === 'systemProxy') {
          api.proxyToggle(on ? 'start' : 'stop')
            .then(function (reply) {
              const sub = ui.$('[data-role="takeover-systemProxy"] [data-role="sub"]', node);
              if (sub) sub.textContent = on ? ('已启用 · ' + ((reply && reply.mode) || 'redirect')) : ('端口 ' + ((state.status && state.status.mixedPort) || '—') + ' · 未接管');
              ui.toast(on ? '透明代理已开启' : '透明代理已关闭', 'ok');
              return refreshStatus().catch(function () {});
            })
            .catch(function (error) {
              ui.setSwitch(button, !on);
              ui.toast('操作失败: ' + error.message, 'error');
            })
            .then(function () { button.dataset.busy = ''; button.disabled = false; });
          return;
        }
        const patch = {};
        patch[key] = on;
        api.saveConfig(patch)
          .then(function (reply) {
            if (key === 'tun') {
              const sub = ui.$('[data-role="takeover-tun"] [data-role="sub"]', node);
              if (sub) sub.textContent = on ? '已接管全局流量' : '未启用';
            }
            if (reply && reply.restartRequired) {
              ui.toast('配置已保存，请重启内核使其生效', 'ok');
            } else {
              ui.toast('设置已保存', 'ok');
            }
            return refreshStatus().catch(function () {});
          })
          .catch(function (error) {
            ui.setSwitch(button, !on);
            ui.toast('设置失败: ' + error.message, 'error');
          })
          .then(function () { button.dataset.busy = ''; button.disabled = false; });
      });
    });

    const toggle = ui.$('[data-act="toggle"]', node);
    if (toggle) {
      toggle.addEventListener('click', function () {
        if (coreBusy) return;
        const running = !!(state.status && state.status.running);
        setCoreBusy(true);
        api.service(running ? 'stop' : 'start')
          .then(function () { ui.toast(running ? '内核已停止' : '内核已启动', 'ok'); return refreshStatus(); })
          .catch(function (error) { ui.toast('操作失败: ' + error.message, 'error'); })
          .then(function () { setCoreBusy(false); });
      });
    }

    const ipButton = ui.$('[data-role="ip"]', node);
    if (ipButton) ipButton.addEventListener('click', function () { copy(ipButton.textContent.trim()); });
    const ipDetail = ui.$('[data-act="ip-detail"]', node);
    if (ipDetail) ipDetail.addEventListener('click', function () { showIpDetail(); });
    const ipRefresh = ui.$('[data-act="refresh-ip"]', node);
    if (ipRefresh) {
      ipRefresh.addEventListener('click', function () {
        if (ipRefresh.dataset.busy === '1') return;
        ipRefresh.dataset.busy = '1';
        ipRefresh.disabled = true;
        ipRefresh.classList.add('is-refreshing');
        const sampledBefore = Number((state.status && state.status.ipSampledAt) || 0);
        const settle = function () {
          let tries = 0;
          const poll = function () {
            return refreshStatus().then(function () {
              const s = state.status || {};
              if (!s.ipRefreshing && Number(s.ipSampledAt || 0) > sampledBefore) {
                ui.toast('IP 归属地已更新', 'ok');
                return;
              }
              if (!s.ipRefreshing) {
                const at = Number(s.ipSampledAt || 0);
                const time = at ? new Date(at * 1000).toLocaleTimeString() : '未知';
                ui.toast('IP 刷新失败，暂保留 ' + time + ' 的数据；可再点一次重试', 'error');
                return;
              }
              if (++tries > 100) {
                ui.toast('IP 刷新仍在进行，可稍后查看', 'error');
                return;
              }
              return new Promise(function (resolve) { window.setTimeout(resolve, 1500); }).then(poll);
            });
          };
          return poll();
        };
        api.refreshIpInfo()
          .then(settle)
          .catch(function (error) {
            ui.toast('刷新失败: ' + error.message, 'error');
            return refreshStatus().catch(function () {});
          })
          .then(function () {
            ipRefresh.dataset.busy = '';
            ipRefresh.disabled = false;
            ipRefresh.classList.remove('is-refreshing');
          });
      });
    }
    const copyButton = ui.$('[data-act="copy-ip"]', node);
    if (copyButton) copyButton.addEventListener('click', function () { copy((state.status && state.status.localIp) || ''); });

    ui.$$('[data-go]', node).forEach(function (item) {
      ui.pressable(item, function () { navigate(item.getAttribute('data-go')); });
    });
  }

  function copy(text) {
    if (!text) return;
    const done = function () { ui.toast('已复制 ' + text, 'ok'); };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done).catch(function () { fallbackCopy(text, done); });
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, done) {
    const area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try { document.execCommand('copy'); done(); } catch (error) { ui.toast('复制失败', 'error'); }
    area.remove();
  }

  function updateDashboard(status) {
    const node = dashboardNode;
    if (!node) return;
    const running = !!status.running;

    const card = ui.$('[data-role="status"]', node);
    if (card) card.classList.toggle('is-running', running);
    const chip = ui.$('[data-role="state-chip"]', node);
    if (chip) {
      chip.className = 'chip ' + (running ? 'is-ok' : '');
      chip.innerHTML = '<i class="chip-dot"></i>' + (running ? '运行中' : '已停止');
    }
    const country = ui.$('[data-role="country"]', node);
    if (country) country.textContent = (status.countryCode || '--').toUpperCase();
    const ipRefresh = ui.$('[data-act="refresh-ip"]', node);
    if (ipRefresh) {
      const busy = !!status.ipRefreshing || ipRefresh.dataset.busy === '1';
      ipRefresh.classList.toggle('is-refreshing', busy);
      ipRefresh.disabled = busy;
    }
    const ip = ui.$('[data-role="ip"]', node);
    if (ip && status.outboundIp && ip.textContent !== status.outboundIp) {
      ip.textContent = status.outboundIp;
    }
    const ip6 = ui.$('[data-role="ip6"]', node);
    if (ip6) {
      const v6 = status.outboundIp6 || '';
      const text = v6 ? 'IPv6 ' + v6 : '';
      if (ip6.textContent !== text) ip6.textContent = text;
      ip6.style.display = v6 ? '' : 'none';
    }
    const uptime = ui.$('[data-role="uptime"]', node);
    if (uptime) uptime.textContent = running ? ui.duration(status.uptime) : '—';
    const org = ui.$('[data-role="org"]', node);
    const info = status.ipInfo || {};
    if (org) {
      // Same composition as the render path: localized owner first, ASN as
      // the second segment, region line when no owner is known.
      const owner = [info.isp || '', info.org || '', status.organization || '']
        .filter(function (s) { return s && s !== '未知' && s !== '查询失败'; })[0] || '';
      const loc = [info.country || '', info.city || ''].filter(Boolean).join(' · ');
      org.textContent = owner ? [owner, info.asn || ''].filter(Boolean).join(' · ') : (loc || '—');
      org.setAttribute('title', [owner, info.asn || '', loc].filter(Boolean).join(' · '));
    }
    const qualityChip = ui.$('[data-role="quality"]', node);
    const qualityNow = status.quality || {};
    if (qualityChip) {
      qualityChip.textContent = qualityNow.level || '—';
      qualityChip.className = 'chip ' + (qualityNow.level === '干净' || qualityNow.level === '质量优' ? 'is-ok' : 'is-warn');
    }
    const locationChip = ui.$('[data-role="location"]', node);
    if (locationChip) {
      const loc = [info.country || '', info.city || ''].filter(Boolean).join(' · ');
      locationChip.textContent = loc;
      locationChip.style.display = loc ? '' : 'none';
    }

    const toggle = ui.$('[data-act="toggle"]', node);
    if (toggle) {
      toggle.classList.toggle('is-running', running);
      const stateFlag = running ? '1' : '0';
      if (toggle.getAttribute('data-state') !== stateFlag) {
        toggle.setAttribute('data-state', stateFlag);
        const glyph = ui.$('.start-glyph', toggle);
        if (glyph) glyph.innerHTML = window.ANOVEXIcons.fabGlyph(running);
      }
      toggle.setAttribute('aria-label', coreBusy ? '正在处理…' : (running ? '停止内核' : '启动内核'));
    }

    const traffic = status.traffic || {};
    [['up', traffic.upRate, traffic.totalUp, traffic.peakUp], ['down', traffic.downRate, traffic.totalDown, traffic.peakDown]].forEach(function (row) {
      const dir = row[0];
      const value = ui.splitBytes(row[1] || 0);
      const valueNode = ui.$('[data-role="speed-' + dir + '"] [data-role="value"]', node);
      const unitNode = ui.$('[data-role="speed-' + dir + '"] [data-role="unit"]', node);
      const totalNode = ui.$('[data-role="speed-' + dir + '"] [data-role="total"]', node);
      const peakNode = ui.$('[data-role="speed-' + dir + '"] [data-role="peak"]', node);
      if (valueNode) {
        ui.countUp(valueNode, Number(value.value), function (v) { return v.toFixed(1); });
        if (unitNode) unitNode.textContent = value.unit + '/s';
      }
      if (totalNode) totalNode.textContent = '累计 ' + ui.bytes(row[2] || 0);
      if (peakNode) peakNode.textContent = '峰值 ' + ui.rate(row[3] || 0);
      const chart = ui.$('[data-role="speed-' + dir + '"] [data-role="chart"]', node);
      if (chart) ui.renderChart(chart, dir === 'up' ? state.history.up : state.history.down, { minScale: 8192 });
      const mobileValue = ui.$('[data-role="m-' + dir + '"]', node);
      if (mobileValue) ui.countUp(mobileValue, Number(value.value), function (v) { return v.toFixed(1); });
      const mobileUnit = ui.$('[data-role="m-unit-' + dir + '"]', node);
      if (mobileUnit) mobileUnit.textContent = value.unit + '/s';
      const mobileTotal = ui.$('[data-role="m-total-' + dir + '"]', node);
      if (mobileTotal) mobileTotal.textContent = '累计 ' + ui.bytes(row[2] || 0);
      const mobileChart = ui.$('[data-role="m-chart-' + dir + '"]', node);
      if (mobileChart) ui.renderChart(mobileChart, dir === 'up' ? state.history.up : state.history.down, { height: 46, minScale: 8192 });
    });

    ui.$$('[data-mode]', node).forEach(function (button) {
      button.classList.toggle('is-active', button.getAttribute('data-mode') === status.mode);
    });

    ['systemProxy', 'tun'].forEach(function (kind) {
      const tile = ui.$('[data-role="takeover-' + kind + '"]', node);
      if (!tile) return;
      const on = !!status[kind];
      const sw = ui.$('[data-switch]', tile);
      if (sw && sw.dataset.busy !== '1') ui.setSwitch(sw, on);
      const iconNode = ui.$('[data-role="icon"]', tile);
      if (iconNode) iconNode.classList.toggle('is-on', on);
      const sub = ui.$('[data-role="sub"]', tile);
      if (sub && kind === 'tun') sub.textContent = on ? '已接管全局流量' : '未启用';
      if (sub && kind === 'systemProxy') sub.textContent = '端口 ' + (status.mixedPort || '—');
    });

    const lan = ui.$('[data-role="lan-ip"]', node);
    if (lan) lan.textContent = status.localIp || '—';

    const profile = ui.$('[data-role="profile"]', node);
    if (profile && status.profile) {
      const name = ui.$('.profile-name', profile);
      if (name) name.textContent = status.profile.name || '未选择配置';
      const wave = ui.$('.wave', profile);
      if (wave) wave.innerHTML = ui.wave(Number(status.profile.usedShare) || 0, 300, 12);
    }

    const connCount = ui.$('[data-role="conn-count"]', node);
    if (connCount) connCount.textContent = ui.count(status.stats ? status.stats.connections : 0);

    /* Service / memory / profile cards must track live status too, not just
     * the values captured at first render. */
    const serviceList = ui.$('[data-role="service-list"]', node);
    if (serviceList) {
      const services = status.services || [];
      serviceList.innerHTML = services.length ? services.map(function (item) {
        return '<div class="service-row">' + ui.letterTile(item.label) +
          '<span class="tile-copy"><span class="tile-title">' + ui.esc(item.label) + '</span></span>' +
          '<span class="service-value' + (item.ok ? '' : ' is-bad') + '">' +
          (item.delay ? ui.esc(item.delay) + ' ms' : '超时') + '</span></div>';
      }).join('') : '<div class="service-row">' + ui.letterTile(running ? 'M' : 'X') +
        '<span class="tile-copy"><span class="tile-title">' + (running ? '内核运行中' : '内核已停止') + '</span></span>' +
        '<span class="service-value' + (running ? '' : ' is-bad') + '">' + (running ? '正常' : '离线') + '</span></div>';
    }

    const memory = status.memory || {};
    const memSys = memory.system || {};
    const memProc = memory.process || { rss: memory.app || 0 };
    const memPercent = ui.$('[data-role="memory-percent"]', node);
    if (memPercent) {
      const pct = Number(memSys.usedPercent) || 0;
      memPercent.textContent = (memSys.total || 0) > 0 ? pct + '%' : '—';
      const wrap = memPercent.parentElement;
      if (wrap) wrap.className = 'memory-value' + ((memSys.total || 0) > 0 ? (pct >= 85 ? ' is-bad' : pct >= 70 ? ' is-warn' : ' is-primary') : '');
    }
    const memUsed = ui.$('[data-role="mem-used"]', node);
    if (memUsed) memUsed.style.width = ((memSys.total || 0) > 0 ? (Number(memSys.usedPercent) || 0) : 0) + '%';
    const memUsedText = ui.$('[data-role="mem-used-text"]', node);
    if (memUsedText) memUsedText.textContent = ui.bytes(memSys.used || 0);
    const memAvailText = ui.$('[data-role="mem-avail-text"]', node);
    if (memAvailText) memAvailText.textContent = ui.bytes(memSys.available || 0);
    const memTotalText = ui.$('[data-role="mem-total-text"]', node);
    if (memTotalText) memTotalText.textContent = ui.bytes(memSys.total || 0);
    const memRss = ui.$('[data-role="mem-rss"]', node);
    if (memRss) memRss.textContent = ui.bytes(memProc.rss || 0);

    const profileChip = ui.$('[data-role="profile"] .card-end .chip', node);
    if (profileChip && status.profile) profileChip.textContent = (status.profile.proxies || 0) + ' 节点';
    const profileMeta = ui.$('[data-role="profile"] .profile-meta', node);
    if (profileMeta && status.profile) {
      profileMeta.innerHTML = '<span>更新于 ' + ui.esc(status.profile.updatedAt || '—') + '</span>' +
        (status.profile.expireDays ? '<span>剩余 ' + ui.esc(status.profile.expireDays) + ' 天</span>' : '');
    }
    const usageRow = ui.$('[data-role="profile"] .usage-row', node);
    if (usageRow && status.profile && status.profile.total !== undefined) {
      const share = Number(status.profile.usedShare) || 0;
      usageRow.innerHTML = '<strong>' + (share * 100).toFixed(1).replace(/\.0$/, '') + '% 已用</strong>' +
        '<span>' + ui.esc(status.profile.used || '0 B') + ' / ' + ui.esc(status.profile.total || '0 B') + '</span>';
    }

    const groupsCardNode = ui.$('[data-role="groups"]', node);
    if (groupsCardNode && status.proxyGroups) {
      const info = status.proxyGroups;
      const countChipNode = ui.$('.card-end .chip', groupsCardNode);
      if (countChipNode) countChipNode.textContent = String(info.count || 0);
      const warnChip = ui.$('.card-end .chip.is-warn', groupsCardNode);
      if (info.timeout && !warnChip) {
        ui.$('.card-end', groupsCardNode).insertAdjacentHTML('afterbegin',
          '<span class="chip is-warn">' + ui.esc(info.timeout) + ' 超时</span>');
      }
      const gl = ui.$('[data-role="group-list"]', groupsCardNode);
      if (gl) {
        gl.innerHTML = (info.groups || []).slice(0, 6).map(function (group) {
          return '<div class="group-row">' + ui.letterTile(group.name) +
            '<span class="group-copy"><span class="group-name">' + ui.esc(group.name) + '</span>' +
              '<span class="group-now">' + ui.esc(group.now || '—') + '</span></span>' +
            '<span class="chip">' + ui.esc(group.count || 0) + '</span></div>';
        }).join('');
      }
    }
  }

  function connectionsTable(list) {
    return '<table class="data"><thead><tr>' +
      '<th>目标</th><th>协议</th><th>出口</th><th class="num">下载</th><th class="num">上传</th><th>时长</th>' +
      '</tr></thead><tbody>' + list.map(function (item) {
        return '<tr>' +
          '<td title="' + ui.esc(item.host) + '">' + ui.esc(item.host) + ':' + ui.esc(item.port) + '</td>' +
          '<td class="is-muted">' + ui.esc((item.network || 'tcp').toUpperCase()) + '</td>' +
          '<td>' + ui.esc(item.chain || '-') + '</td>' +
          '<td class="num">' + ui.bytes(item.down) + '</td>' +
          '<td class="num">' + ui.bytes(item.up) + '</td>' +
          '<td class="is-muted">' + ui.duration(item.duration) + '</td>' +
          '</tr>';
      }).join('') + '</tbody></table>';
  }

  async function renderDashboard() {
    const token = ++mountToken;
    dashboardUnsubs.forEach(function (off) { off(); });
    dashboardUnsubs = [];
    dashboardNode = renderDashboardShell(state.status || { running: false, proxyGroups: {} });
    viewRoot.innerHTML = '';
    viewRoot.appendChild(dashboardNode);
    applyDashLayout(dashboardNode);
    window.ANOVEXIcons.mount(dashboardNode);
    bindDashboard(dashboardNode);
    bindLayoutEditor(dashboardNode);

    /* Connections are pushed on the realtime channel; the fallback poller
     * inside the communication layer covers an unavailable socket. */
    dashboardUnsubs.push(comm.watch('connections', function (list) {
      if (token !== mountToken || !dashboardNode || !list) return;
      const table = ui.$('[data-role="connections-table"]', dashboardNode);
      if (table && list.length) table.innerHTML = connectionsTable(list.slice(0, 8));
    }));
  }

  /* ----------------------------------------------------------------- router */

  function setHeader(title, subtitle) {
    pageTitle.textContent = title;
    pageSub.textContent = subtitle || '';
    document.querySelector('.app-header').classList.toggle('has-sub', !!subtitle);
  }

  function skeleton() {
    viewRoot.innerHTML = '<div class="view page">' + ui.skeletonRows(6) + '</div>';
  }

  async function renderView(name, force) {
    viewTeardown.forEach(function (fn) { try { fn(); } catch (error) { console.error(error); } });
    viewTeardown = [];
    /* Dashboard subscriptions live outside viewTeardown: leaving the
     * dashboard must drop them too, or the connections watch keeps polling
     * (and re-pushing) for the rest of the session. */
    dashboardUnsubs.forEach(function (off) { try { off(); } catch (error) { console.error(error); } });
    dashboardUnsubs = [];
    if (name === 'dashboard') { await renderDashboard(); return; }
    ui.stopAll();
    if (!force) skeleton();
    const builder = views[name];
    const token = ++mountToken;
    const ctx = {
      api: api,
      comm: comm,
      state: state,
      meta: comm.meta,
      navigate: function (next) { window.location.hash = '#/' + next; },
      refreshStatus: refreshStatus,
      /* Subscribe to a shared topic; the returned function must be called
       * on unmount (view teardown). */
      watch: function (topic, handler) { return comm.watch(topic, handler); },
      refresh: function (topic) { return comm.refresh(topic, { force: true }); },
      reloadProfiles: async function () {
        await comm.refresh('profiles', { force: true }).catch(function () {});
        if (token === mountToken && ctx.onProfiles) ctx.onProfiles();
      },
      reloadProxies: async function () {
        await comm.refresh('proxies', { force: true }).catch(function () {});
        if (token === mountToken && ctx.onProxies) ctx.onProxies();
      },
      reloadConnections: async function () {
        await comm.refresh('connections', { force: true }).catch(function () {});
        if (token === mountToken && ctx.onConnections) ctx.onConnections();
      },
      setTheme: setTheme,
      themePref: themePref,
      cycleTheme: cycleTheme,
      openLayoutEditor: function () { openLayoutEditor(); },
      copy: copy,
      onTeardown: function (fn) { viewTeardown.push(fn); }
    };
    const node = builder(ctx);
    viewRoot.innerHTML = '';
    viewRoot.appendChild(node);
    window.ANOVEXIcons.mount(node);
  }

  function navigate(name) {
    if (!META[name]) name = 'dashboard';
    if (current === name && name !== 'dashboard') return;
    const splash = document.getElementById('boot-splash');
    if (splash) { splash.classList.add('is-done'); window.setTimeout(function () { splash.remove(); }, 500); }
    current = name;
    paintNav(name);
    ui.stopAll();
    setHeader(META[name], '');
    viewRoot.classList.remove('view-in');
    renderView(name).then(function () {
      window.requestAnimationFrame(function () { viewRoot.classList.add('view-in'); });
    }).catch(function (error) {
      viewRoot.innerHTML = '<div class="view page">' + ui.empty(error.message, 'info') + '</div>';
    });
  }

  window.addEventListener('hashchange', function () {
    navigate((window.location.hash || '#/dashboard').replace('#/', ''));
  });
  /* Resizing used to rebuild the whole dashboard, restarting every counter
   * and chart animation. Only a breakpoint change re-renders; otherwise the
   * width-dependent charts are redrawn in place. */
  let lastMobile = isMobile();
  window.addEventListener('resize', ui.debounce(function () {
    const mobile = isMobile();
    if (mobile !== lastMobile) {
      lastMobile = mobile;
      if (current === 'dashboard') renderDashboard();
    } else if (current === 'dashboard' && dashboardNode) {
      ui.$$('[data-role="chart"]', dashboardNode).forEach(function (chart) {
        const card = chart.closest('[data-role^="speed-"]');
        const up = card && card.getAttribute('data-role') === 'speed-up';
        ui.renderChart(chart, up ? state.history.up : state.history.down, { minScale: 8192 });
      });
      ui.$$('[data-role^="m-chart-"]', dashboardNode).forEach(function (chart) {
        const up = chart.getAttribute('data-role') === 'm-chart-up';
        ui.renderChart(chart, up ? state.history.up : state.history.down, { height: 46, minScale: 8192 });
      });
    }
    positionSlider(current);
  }, 400));

  /* ------------------------------------------------------ rail utility bar */

  function bindRail() {
    const rail = document.getElementById('rail');
    const collapse = document.getElementById('rail-collapse');
    if (collapse && rail) {
      function syncCollapseUi(collapsed) {
        collapse.setAttribute('aria-label', collapsed ? '展开导航' : '收起导航');
        collapse.setAttribute('title', collapsed ? '展开导航' : '收起导航');
        collapse.innerHTML = window.ANOVEXIcons.svg(collapsed ? 'sidebarOpen' : 'sidebar', 20);
      }
      try {
        if (window.localStorage.getItem('anovex.rail') === 'collapsed') rail.classList.add('is-collapsed');
      } catch (error) { /* ignore */ }
      syncCollapseUi(rail.classList.contains('is-collapsed'));
      collapse.addEventListener('click', function () {
        const collapsed = rail.classList.toggle('is-collapsed');
        syncCollapseUi(collapsed);
        try { window.localStorage.setItem('anovex.rail', collapsed ? 'collapsed' : 'full'); } catch (error) { /* ignore */ }
        positionSlider(current);
      });
    }
    const themeBtn = document.getElementById('rail-theme');
    if (themeBtn) themeBtn.addEventListener('click', cycleTheme);
    const themeCycle = document.getElementById('theme-cycle');
    if (themeCycle) themeCycle.addEventListener('click', cycleTheme);
    /* 核心状态 = 手动启停内核,与仪表盘圆形按钮同一行为。内核由此由用户
     * 手动控制(LuCI 的开关只管 WebUI 后端,不碰内核)。 */
    const toggleCore = function () {
      if (coreBusy) return;
      const running = !!(state.status && state.status.running);
      setCoreBusy(true);
      api.service(running ? 'stop' : 'start')
        .then(function () { return refreshStatus(); })
        .catch(function () { /* offline: refreshStatus already marked it */ })
        .then(function () { setCoreBusy(false); });
    };
    const sideStatus = document.getElementById('rail-status');
    if (sideStatus) sideStatus.addEventListener('click', toggleCore);
    const headStatus = document.getElementById('core-status');
    if (headStatus) headStatus.addEventListener('click', toggleCore);
  }

  window.ANOVEXIcons.mount(document);
  buildNav();
  bindRail();
  applyTheme();

  /* Single status subscription for the whole shell: header, rail, dashboard
   * and the settings page all read the same pushed snapshot. */
  comm.watch('status', function (status) {
    if (!status) return;
    updateChrome(status);
    if (current === 'dashboard' && dashboardNode) updateDashboard(status);
    if (current === 'settings') {
      const node = ui.$('[data-role="state"]', viewRoot);
      if (node) node.textContent = status.running ? '运行中' : '已停止';
    }
  });
  comm.watch('tasks', notifyTaskFailures);
  comm.onMeta(paintLive);
  comm.start();

  navigate((window.location.hash || '#/dashboard').replace('#/', ''));
  refreshStatus().catch(function () {});
})();
