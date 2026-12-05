/* View: DNS 进阶 — mihomo-style DNS policy: role servers (fallback / proxy-server
 * nameserver / direct-nameserver), fallback filter and per-domain policy.
 *
 * File-backed via GET /dns/config; saving goes through the same /config PUT as the basic
 * settings, which rewrites the TOML `[dns]` section and reloads a live core. Basic settings
 * never wipe these fields (backend merges absent keys from the current file).
 *
 * Layout: every control sits on its own full-width block. Long <select> labels used to be
 * squeezed into the right half of a flex row, which broke the page on phones — rows with a
 * control are marked `is-wrap` and stack under their description below 560 px.
 */
(function () {
  'use strict';

  const ui = window.ANOVEXUI;
  const icon = window.ANOVEXIcons.svg;

  function field(title, desc, control, extra) {
    /* A switch keeps the title on one line; only wide controls (select,
     * textarea, input) stack under their description on narrow screens. */
    const wrap = String(control || '').indexOf('class="switch"') === -1;
    return '<div class="settings-row' + (wrap ? ' is-wrap' : '') + '">' +
      '<div class="row-copy"><div class="row-title">' + title + '</div>' +
      (desc ? '<div class="row-desc">' + desc + '</div>' : '') + '</div>' +
      (control || '') + '</div>' + (extra || '');
  }

  function area(role, rows, placeholder) {
    return '<textarea class="input dns-area" data-role="' + role + '" rows="' + rows +
      '" spellcheck="false" autocapitalize="off" autocomplete="off" placeholder="' + placeholder + '"></textarea>';
  }

  function dnsAdvanced(ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page dns-advanced';

    root.innerHTML =
      '<div class="page-toolbar">' +
        '<div class="grow muted" data-role="state">读取配置中…</div>' +
        '<button class="btn is-primary" data-act="save" type="button">' + icon('check', 16) + '保存</button>' +
      '</div>' +
      '<div class="dns-status" data-role="engine" role="status"></div>' +
      '<section class="card is-flush">' +
        '<div class="card-head"><span class="glyph" data-icon="dns"></span><span class="card-title">局域网 DNS</span>' +
          '<span class="card-end"><button class="switch" role="switch" aria-checked="false" aria-label="接管局域网 DNS" data-role="lan" type="button"><span class="thumb"></span></button></span></div>' +
        '<div class="dns-status" data-role="lan-status" role="status"></div>' +
        '<p class="sheet-note">打开后把路由器 dnsmasq 的上游指向 DNS 引擎，内网设备的查询会进入引擎并按这里的规则分流。引擎停止响应时 dnsmasq 自动回退到原上游，不会断网。</p>' +
      '</section>' +
      '<section class="card">' +
        '<div class="card-head"><span class="glyph" data-icon="dns"></span><span class="card-title">主域名解析服务器</span></div>' +
        field('启用 DNS 引擎',
          '关闭后由系统 DNS 解析；开启时按下方服务器与分流规则解析（原「设置」页 DNS 项已合并至此）',
          '<button class="switch" role="switch" aria-checked="false" aria-label="启用 DNS 引擎" data-role="enable" type="button"><span class="thumb"></span></button>') +
        field('域名服务器预设',
          '一键填入主流公共 DNS；国内域名优先使用，每行一个，支持 DoH(https://) / DoT(tls://)',
          '<select class="select dns-role-select" data-role="nsPreset" aria-label="域名服务器预设">' +
            '<option value="">自定义 / 保持</option><option value="ali">阿里 DoH + DoT</option>' +
            '<option value="tencent">腾讯 DoH + DNSPod DoT</option><option value="dnspod">DNSPod DoT</option></select>') +
        area('nameserver', 4, 'https://223.5.5.5/dns-query&#10;tls://dns.alidns.com') +
        '<p class="sheet-note">DoH/DoT 域名的引导解析由内置公共 DNS 自动处理（bootstrap-free，IP 式端点），无需单独配置「默认 DNS」。</p>' +
      '</section>' +
      '<section class="card">' +
        '<div class="card-head"><span class="glyph" data-icon="dns"></span><span class="card-title">服务器分组</span></div>' +
        field('Fallback 服务器',
          '国外域名使用；主 nameserver 结果非 CN 时也回退到这里。每行一个 DoH / DoT / UDP 地址',
          '<select class="select dns-role-select" data-role="fallbackPreset" aria-label="Fallback 预设">' +
            '<option value="">自定义 / 保持</option><option value="cloudflare">Cloudflare DoH/DoT</option>' +
            '<option value="google">Google DoH/DoT</option><option value="quad9">Quad9 DoH/DoT</option>' +
            '<option value="adguard">AdGuard DoH/DoT</option><option value="mixed">Cloudflare + Google</option></select>') +
        area('fallback', 3, 'https://1.1.1.1/dns-query&#10;tls://8.8.4.4') +
        field('代理节点域名解析 <span class="chip chip-plain" data-role="psn-source">读取中</span>',
          'proxy-server-nameserver：优先使用订阅下发配置解析节点域名；加密 DNS 经公共引导 DNS 直连，不进代理，避免循环依赖',
          '<select class="select dns-role-select" data-role="psnPreset" aria-label="节点解析预设">' +
            '<option value="">自定义 / 保持</option><option value="cn-mix">阿里 + 腾讯 DoH/DoT（推荐）</option>' +
            '<option value="alidns">阿里云公共 DoH/DoT</option><option value="dnspod">腾讯云 DNSPod DoH/DoT</option></select>') +
        area('proxyNs', 3, 'https://dns.alidns.com/dns-query&#10;https://doh.pub/dns-query') +
        field('直连域名解析',
          'direct-nameserver：国内 / 直连规则（geosite:cn）命中的域名使用国内公共 DNS',
          '<select class="select dns-role-select" data-role="directPreset" aria-label="直连解析预设">' +
            '<option value="">自定义 / 保持</option><option value="cn-mix">阿里 + 腾讯 DoH/DoT（推荐）</option>' +
            '<option value="alidns">阿里云公共 DoH/DoT</option><option value="dnspod">腾讯云 DNSPod DoH/DoT</option></select>') +
        area('directNs', 2, 'https://dns.alidns.com/dns-query&#10;https://doh.pub/dns-query') +
        field('DNS 解析 IPv6', 'dns.ipv6：允许返回 AAAA 记录',
          '<button class="switch" role="switch" aria-label="IPv6" data-role="ipv6" type="button"><span class="thumb"></span></button>') +
      '</section>' +
      '<section class="card">' +
        '<div class="card-head"><span class="glyph" data-icon="split"></span><span class="card-title">Fallback 过滤</span></div>' +
        field('GeoIP 判断', '主解析结果非本国 IP 时启用 fallback',
          '<button class="switch" role="switch" aria-label="GeoIP 判断" data-role="geoip" type="button"><span class="thumb"></span></button>') +
        field('GeoIP 国家码', '默认 CN，两位字母',
          '<input class="input dns-code-input" data-role="geoipCode" maxlength="4" placeholder="CN" inputmode="latin" autocapitalize="characters">') +
        field('污染 IP 网段', 'ipcidr：命中即视为污染，每行一个 CIDR') +
        area('ipcidr', 2, '240.0.0.0/4') +
        field('强制 Fallback 域名', 'domain：这些域名始终使用 fallback 结果') +
        area('fbDomain', 2, '+.google.com') +
      '</section>' +
      '<section class="card">' +
        '<div class="card-head"><span class="glyph" data-icon="tune"></span><span class="card-title">分域名策略</span></div>' +
        field('nameserver-policy', '每行「域名匹配 = 服务器」，多个服务器用逗号分隔；支持 +.example.com 与 geosite:cn') +
        area('policy', 4, '+.internal.example.com = 10.0.0.1&#10;geosite:cn = 223.5.5.5,119.29.29.29') +
        '<p class="sheet-note">保存写入 config.toml 的 [dns] 段，内核运行中会自动重载；基础设置页的修改不会清掉这里的进阶字段。</p>' +
      '</section>';

    const stateLine = ui.$('[data-role="state"]', root);
    const engineLine = ui.$('[data-role="engine"]', root);
    const lanSwitch = ui.$('[data-role="lan"]', root);
    const lanLine = ui.$('[data-role="lan-status"]', root);
    const el = {
      enable: ui.$('[data-role="enable"]', root),
      nsPreset: ui.$('[data-role="nsPreset"]', root),
      nameserver: ui.$('[data-role="nameserver"]', root),
      fallbackPreset: ui.$('[data-role="fallbackPreset"]', root),
      fallback: ui.$('[data-role="fallback"]', root),
      psnPreset: ui.$('[data-role="psnPreset"]', root),
      psnSource: ui.$('[data-role="psn-source"]', root),
      proxyNs: ui.$('[data-role="proxyNs"]', root),
      directPreset: ui.$('[data-role="directPreset"]', root),
      directNs: ui.$('[data-role="directNs"]', root),
      ipv6: ui.$('[data-role="ipv6"]', root),
      geoip: ui.$('[data-role="geoip"]', root),
      geoipCode: ui.$('[data-role="geoipCode"]', root),
      ipcidr: ui.$('[data-role="ipcidr"]', root),
      fbDomain: ui.$('[data-role="fbDomain"]', root),
      policy: ui.$('[data-role="policy"]', root)
    };
    let baseDns = null;

    function lines(area) {
      return area.value.split('\n').map(function (s) { return s.trim(); }).filter(Boolean);
    }
    function bindSwitch(node) {
      node.addEventListener('click', function () { node.classList.toggle('is-on'); });
    }
    bindSwitch(el.enable);
    bindSwitch(el.ipv6);
    bindSwitch(el.geoip);

    const NS_PRESETS = {
      ali: [
        'https://223.5.5.5/dns-query',
        'https://dns.alidns.com/dns-query',
        'tls://dns.alidns.com'
      ],
      tencent: [
        'https://doh.pub/dns-query',
        'https://1.12.12.12/dns-query',
        'tls://dot.pub'
      ],
      dnspod: ['https://doh.pub/dns-query', 'tls://dot.pub']
    };
    el.nsPreset.addEventListener('change', function () {
      const preset = NS_PRESETS[el.nsPreset.value];
      if (preset) { el.nameserver.value = preset.join('\n'); autoGrow(el.nameserver); }
    });

    const CN_PRESETS = {
      'cn-mix': [
        'https://dns.alidns.com/dns-query',
        'https://doh.pub/dns-query',
        'tls://dns.alidns.com',
        'tls://dot.pub'
      ],
      alidns: ['https://dns.alidns.com/dns-query', 'https://223.5.5.5/dns-query', 'tls://dns.alidns.com'],
      dnspod: ['https://doh.pub/dns-query', 'https://120.53.53.53/dns-query', 'tls://dot.pub']
    };
    const FOREIGN_PRESETS = {
      cloudflare: ['https://1.1.1.1/dns-query', 'https://1.0.0.1/dns-query', 'tls://1.1.1.1'],
      google: ['https://8.8.8.8/dns-query', 'https://8.8.4.4/dns-query', 'tls://8.8.8.8'],
      quad9: ['https://9.9.9.9/dns-query', 'tls://9.9.9.9'],
      adguard: ['https://94.140.14.14/dns-query', 'tls://94.140.14.14'],
      mixed: ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query', 'tls://1.1.1.1']
    };
    el.fallbackPreset.addEventListener('change', function () {
      const preset = FOREIGN_PRESETS[el.fallbackPreset.value];
      if (preset) { el.fallback.value = preset.join('\n'); autoGrow(el.fallback); }
    });
    el.psnPreset.addEventListener('change', function () {
      const preset = CN_PRESETS[el.psnPreset.value];
      if (preset) { el.proxyNs.value = preset.join('\n'); autoGrow(el.proxyNs); }
    });
    el.directPreset.addEventListener('change', function () {
      const preset = CN_PRESETS[el.directPreset.value];
      if (preset) { el.directNs.value = preset.join('\n'); autoGrow(el.directNs); }
    });

    /* Read-only engine state: an "advanced DNS" page that never mentions whether the resolver
     * is actually listening leaves the query log looking broken for no visible reason. */
    function renderEngine(dns, running) {
      if (!running) {
        engineLine.innerHTML = '<span class="chip is-warn">DNS 引擎未启用</span>' +
          '<span class="muted">配置 dns.servers 后引擎才会解析</span>';
        return;
      }
      const listening = dns.listening === undefined ? dns.listen_port != null : dns.listening === true;
      if (!listening) {
        engineLine.innerHTML = '<span class="chip is-warn">服务端未监听</span>' +
          '<span class="muted">设置 dns.listen_port（推荐 1053）或打开 dns.auto_listen，内网查询才会进入引擎</span>';
        return;
      }
      engineLine.innerHTML = '<span class="chip is-ok">监听 ' +
        ui.esc((dns.listen || '127.0.0.1') + ':' + (dns.listen_port || 1053)) + '</span>' +
        '<span class="muted">开启下方「局域网 DNS」后，内网查询会进入这里并出现在「DNS 查询」页</span>';
    }

    /* LAN wiring: the engine is only observable when real clients reach it, so the takeover
     * lives here next to the server groups instead of a buried settings row. */
    let lanBusy = false;
    function renderLan(state) {
      if (!state || state.supported === false) {
        lanSwitch.disabled = true;
        lanSwitch.classList.remove('is-on');
        lanLine.innerHTML = '<span class="chip is-warn">不支持</span>' +
          '<span class="muted">' + ui.esc((state && state.note) || '当前系统没有 dnsmasq，无法接管内网 DNS') + '</span>';
        return;
      }
      const on = state.enabled === true;
      lanSwitch.disabled = false;
      lanSwitch.classList.toggle('is-on', on);
      lanSwitch.setAttribute('aria-checked', on ? 'true' : 'false');
      lanLine.innerHTML = (on
        ? '<span class="chip is-ok">已接管</span>'
        : '<span class="chip is-warn">未接管</span>') +
        '<span class="muted">' + ui.esc(state.note || '') + '</span>' +
        (state.engineUpstream ? '<span class="chip chip-plain">' + ui.esc(state.engineUpstream) + '</span>' : '');
    }
    function loadLan() {
      api.dnsLan().then(renderLan).catch(function (error) {
        lanLine.innerHTML = '<span class="chip is-warn">读取失败</span><span class="muted">' + ui.esc(error.message || String(error)) + '</span>';
      });
    }
    lanSwitch.addEventListener('click', function () {
      if (lanBusy || lanSwitch.disabled) return;
      const next = !lanSwitch.classList.contains('is-on');
      lanBusy = true;
      lanSwitch.classList.toggle('is-on', next);
      lanLine.innerHTML = '<span class="chip chip-plain">' + (next ? '正在接管…' : '正在恢复…') + '</span>';
      api.setDnsLan(next)
        .then(function (state) {
          renderLan(state);
          ui.toast(next ? '内网 DNS 已切到引擎' : '内网 DNS 已恢复原上游', 'ok');
        })
        .catch(function (error) {
          renderLan({ supported: true, enabled: !next, note: '操作失败，已回滚：' + (error.message || error) });
          ui.toast('操作失败: ' + (error.message || error), 'error');
        })
        .then(function () { lanBusy = false; loadLan(); });
    });
    loadLan();

    /* Textareas grow with their content: on a phone a fixed 3-row box either hides most of
     * the list behind an inner scrollbar or wastes half a screen. */
    function autoGrow(area) {
      const max = 320;
      area.style.height = 'auto';
      const needed = area.scrollHeight + 4;
      area.style.height = Math.min(needed, max) + 'px';
      area.style.overflowY = needed > max ? 'auto' : 'hidden';
    }
    ui.$$('.dns-area', root).forEach(function (area) {
      area.addEventListener('input', function () { autoGrow(area); });
    });

    api.dnsConfig().then(function (data) {
      const dns = data.dns || {};
      baseDns = dns;
      el.enable.classList.toggle('is-on', dns.enable !== false);
      el.nameserver.value = (dns.nameserver || []).join('\n');
      el.fallback.value = (dns.fallback || []).join('\n');
      const cfgPsn = dns['proxy-server-nameserver'] || [];
      const effPsn = dns['effective-proxy-server-nameserver'] || cfgPsn;
      el.proxyNs.value = (cfgPsn.length ? cfgPsn : effPsn).join('\n');
      const fromSub = dns['proxy-server-nameserver-source'] === 'subscription' || cfgPsn.length > 0;
      el.psnSource.textContent = fromSub
        ? ('订阅/配置下发 · ' + effPsn.length + ' 项')
        : ('内置公共默认 · ' + effPsn.length + ' 项');
      el.psnSource.className = 'chip ' + (fromSub ? 'is-ok' : 'chip-plain');
      el.directNs.value = (dns['direct-nameserver'] || []).join('\n');
      el.ipv6.classList.toggle('is-on', dns.ipv6 === true);
      const fb = dns['fallback-filter'] || {};
      el.geoip.classList.toggle('is-on', fb.geoip === true);
      el.geoipCode.value = fb['geoip-code'] || '';
      el.ipcidr.value = (fb.ipcidr || []).join('\n');
      el.fbDomain.value = (fb.domain || []).join('\n');
      const policy = dns['nameserver-policy'] || {};
      el.policy.value = Object.keys(policy).map(function (key) {
        const servers = policy[key];
        return key + ' = ' + (Array.isArray(servers) ? servers.join(',') : servers);
      }).join('\n');
      stateLine.textContent = data.running ? '内核运行中，保存后自动重载生效' : '内核未运行，保存后下次启动生效';
      renderEngine(dns, !!data.running);
      ui.$$('.dns-area', root).forEach(autoGrow);
    }).catch(function (error) { stateLine.textContent = error.message; });

    ui.$('[data-act="save"]', root).addEventListener('click', function () {
      const button = this;
      const policy = {};
      let policyError = '';
      lines(el.policy).forEach(function (line) {
        const idx = line.indexOf('=');
        if (idx <= 0) { policyError = '策略行缺少「=」: ' + line; return; }
        const key = line.slice(0, idx).trim();
        const servers = line.slice(idx + 1).split(',').map(function (s) { return s.trim(); }).filter(Boolean);
        if (!key || !servers.length) { policyError = '策略行不完整: ' + line; return; }
        policy[key] = servers;
      });
      if (policyError) { ui.toast(policyError, 'error'); return; }
      const code = el.geoipCode.value.trim().toUpperCase();
      if (code && !/^[A-Z]{2}$/.test(code)) { ui.toast('国家码必须是两位字母，如 CN', 'error'); return; }
      // Keep the basic fields exactly as they are in the file; only the
      // fields owned by this page are overwritten. The enable/nameserver keys
      // were merged here from the old Settings DNS section.
      const enable = el.enable.classList.contains('is-on');
      const dns = Object.assign({}, baseDns || {}, {
        enable: enable,
        'enhanced-mode': 'redir-host',
        nameserver: lines(el.nameserver),
        fallback: lines(el.fallback),
        'proxy-server-nameserver': lines(el.proxyNs),
        'direct-nameserver': lines(el.directNs),
        ipv6: el.ipv6.classList.contains('is-on'),
        'fallback-filter': {
          geoip: el.geoip.classList.contains('is-on'),
          'geoip-code': code || 'CN',
          ipcidr: lines(el.ipcidr),
          domain: lines(el.fbDomain)
        },
        'nameserver-policy': policy
      });
      button.disabled = true;
      api.saveConfig({ dns: dns })
        .then(function (reply) {
          baseDns = dns;
          const warnings = (reply && reply.warnings) || [];
          ui.toast(warnings.length ? ('已保存（' + warnings.join('；') + '）') : 'DNS 进阶配置已保存', warnings.length ? 'warn' : 'ok');
        })
        .catch(function (error) { ui.toast('保存失败: ' + error.message, 'error'); })
        .then(function () { button.disabled = false; });
    });

    return root;
  }

  window.ANOVEXViews = window.ANOVEXViews || {};
  window.ANOVEXViews.dnsAdvanced = dnsAdvanced;
})();
