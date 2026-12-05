/* View: DNS 原生配置 — full coverage of the core `DnsOptions` surface.
 *
 * The other DNS pages speak the mihomo/clash projection (`/dns/config`) which only exposes a
 * small subset of what the core DNS engine actually supports. This page talks to the native
 * endpoints (`GET/PUT /dns/raw`) that read/write the complete `[dns]` section of config.toml,
 * so every field the core understands can be edited here.
 *
 * Two modes:
 *   - 表单 (default): typed controls for scalars + structured JSON editors for servers/groups/
 *     rules and the nested optimistic/prewarm objects.
 *   - JSON: the whole dns object as formatted JSON for power users / copy-paste.
 * Both modes converge on one dns object and save through PUT /dns/raw (core parse + validate).
 */
(function () {
  'use strict';

  const ui = window.ANOVEXUI;
  const icon = window.ANOVEXIcons.svg;

  // Default scaffold shown when a section is empty. Mirrors DnsOptions serde defaults.
  const DEFAULT_DNS = {
    servers: [],
    groups: [],
    rules: [],
    final: null,
    strategy: null,
    timeout: null,
    disable_cache: false,
    disable_expire: false,
    cache_capacity: null,
    reverse_mapping: false,
    client_subnet: null,
    proxy_server_nameserver: [],
    proxy_server_nameserver_fallback: true,
    public_dns_fallback: true,
    optimistic: null,
    prewarm: null,
    independent_cache: false,
    auto_listen: true,
    listen: null,
    listen_port: null,
    udp: true,
    tcp: true,
    tls: null,
    doh_listen: null,
    doh_listen_port: null,
    doh_path: null
  };

  const STRATEGIES = [
    '', 'prefer_ipv4', 'prefer_ipv6', 'ipv4_only', 'ipv6_only'
  ];

  function esc(s) { return ui.esc(s == null ? '' : String(s)); }

  function row(title, desc, control) {
    const wrap = String(control || '').indexOf('class="switch"') === -1;
    return '<div class="settings-row' + (wrap ? ' is-wrap' : '') + '">' +
      '<div class="row-copy"><div class="row-title">' + title + '</div>' +
      (desc ? '<div class="row-desc">' + desc + '</div>' : '') + '</div>' +
      (control || '') + '</div>';
  }

  function input(key, placeholder, type) {
    return '<input class="input" data-k="' + key + '" type="' + (type || 'text') +
      '" placeholder="' + esc(placeholder) + '" autocomplete="off" spellcheck="false">';
  }

  function switchHtml(key, aria) {
    return '<button class="switch" role="switch" aria-checked="false" aria-label="' +
      esc(aria || key) + '" data-k="' + key + '" type="button"><span class="thumb"></span></button>';
  }

  function select(key, options) {
    return '<select class="select" data-k="' + key + '">' + options.map(function (o) {
      const v = Array.isArray(o) ? o[0] : o;
      const label = Array.isArray(o) ? o[1] : (o || '跟随全局');
      return '<option value="' + esc(v) + '">' + esc(label) + '</option>';
    }).join('') + '</select>';
  }

  function area(key, rows, placeholder) {
    return '<textarea class="input" data-k="' + key + '" rows="' + rows +
      '" spellcheck="false" autocapitalize="off" autocomplete="off" placeholder="' +
      esc(placeholder) + '"></textarea>';
  }

  function card(title, glyph, body) {
    return '<section class="card"><div class="card-head"><span class="glyph" data-icon="' +
      (glyph || 'dns') + '"></span><span class="card-title">' + esc(title) +
      '</span></div>' + body + '</section>';
  }

  function nice(value) {
    return value == null ? '' : JSON.stringify(value, null, 2);
  }

  function parseJson(text, label) {
    const trimmed = String(text || '').trim();
    if (!trimmed) return null;
    try {
      return JSON.parse(trimmed);
    } catch (e) {
      throw new Error(label + ' 不是合法 JSON: ' + e.message);
    }
  }

  function dnsNative(ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page dns-native';

    root.innerHTML =
      '<div class="page-toolbar">' +
        '<div class="grow muted" data-role="state">读取原生 DNS 配置中…</div>' +
        '<button class="btn" data-act="mode" type="button">切换到 JSON</button>' +
        '<button class="btn is-primary" data-act="save" type="button">' + icon('check', 16) + '保存</button>' +
      '</div>' +
      '<div class="dns-status" data-role="engine" role="status"></div>' +
      '<div class="callout" data-role="notice" style="display:none"></div>' +

      '<div data-role="form">' +
        card('解析策略', 'tune',
          row('地址族策略 <span class="chip chip-plain">strategy</span>',
            'prefer_ipv4/prefer_ipv6/ipv4_only/ipv6_only；留空跟随各服务器设置',
            select('strategy', STRATEGIES)) +
          row('查询超时 <span class="chip chip-plain">timeout</span>',
            '如 5s、500ms；留空使用内核默认', input('timeout', '5s')) +
          row('独立缓存 <span class="chip chip-plain">independent_cache</span>',
            '为每台服务器维护独立缓存，避免跨上游污染', switchHtml('independent_cache', '独立缓存'))) +

        card('缓存与响应', 'dns',
          row('禁用缓存 <span class="chip chip-plain">disable_cache</span>',
            '关闭后每次查询都访问上游', switchHtml('disable_cache', '禁用缓存')) +
          row('禁用过期缓存 <span class="chip chip-plain">disable_expire</span>',
            'TTL 过期后立即丢弃，不返回陈旧记录', switchHtml('disable_expire', '禁用过期缓存')) +
          row('缓存容量 <span class="chip chip-plain">cache_capacity</span>',
            '缓存条目上限，留空使用内核默认（内部 16 分片）', input('cache_capacity', '4096', 'number')) +
          row('反向映射 <span class="chip chip-plain">reverse_mapping</span>',
            '维护 IP→域名反向映射，便于按域名匹配', switchHtml('reverse_mapping', '反向映射')) +
          row('客户端子网 <span class="chip chip-plain">client_subnet</span>',
            'EDNS Client Subnet，如 1.2.3.0/24', input('client_subnet', '1.2.3.0/24'))) +

        card('内置 DNS 与节点域名解析', 'dns',
          row('强制注入内置公共 DNS <span class="chip chip-plain">public_dns_fallback</span>',
            '每次加载按 tag 补齐国内(阿里/腾讯)+国际(CF/Google/Quad9)加密 DNS，不覆盖自有服务器',
            switchHtml('public_dns_fallback', '强制注入内置 DNS')) +
          row('节点域名内置解析 <span class="chip chip-plain">proxy_server_nameserver_fallback</span>',
            '未配置节点域名解析服务器时使用内置国内 DoH（直连、不进代理，防循环）',
            switchHtml('proxy_server_nameserver_fallback', '节点域名内置解析')) +
          row('节点域名解析服务器 <span class="chip chip-plain">proxy_server_nameserver</span>',
            'JSON 数组；直连解析节点域名，不接受 detour 防循环',
            area('proxy_server_nameserver', 3, '["https://223.5.5.5/dns-query", "tls://8.8.8.8"]'))) +

        card('乐观缓存与预热', 'tune',
          row('乐观缓存 <span class="chip chip-plain">optimistic</span>',
            '开启后 TTL 过期先返回旧值并在后台刷新；JSON 对象或留空',
            area('optimistic', 3, '{"enabled": true, "interval": "10s"}')) +
          row('域名预热 <span class="chip chip-plain">prewarm</span>',
            '定期重解析热点域名；JSON 对象或留空',
            area('prewarm', 3, '{"domains": ["example.com"], "interval": "1h"}'))) +

        card('内置 DNS 服务端监听', 'dns',
          row('自动监听 <span class="chip chip-plain">auto_listen</span>',
            '未设置 listen_port 时自动绑定 127.0.0.1:1053', switchHtml('auto_listen', '自动监听')) +
          row('监听地址 <span class="chip chip-plain">listen</span>',
            '留空默认 127.0.0.1', input('listen', '127.0.0.1')) +
          row('监听端口 <span class="chip chip-plain">listen_port</span>',
            '内置 DNS 服务端口，推荐 1053', input('listen_port', '1053', 'number')) +
          row('UDP / TCP', '内置服务的传输协议',
            '<div style="display:flex;gap:16px;flex-wrap:wrap">' +
            switchHtml('udp', 'UDP') + switchHtml('tcp', 'TCP') + '</div>') +
          row('DoH 监听 <span class="chip chip-plain">doh_listen / doh_listen_port / doh_path</span>',
            'DNS-over-HTTPS 监听地址、端口与路径（RFC 8484）',
            '<div style="display:flex;gap:8px;flex-wrap:wrap">' +
            input('doh_listen', '127.0.0.1') + input('doh_listen_port', '1054', 'number') +
            input('doh_path', '/dns-query') + '</div>') +
          row('DoT 入站 TLS <span class="chip chip-plain">tls</span>',
            'JSON 对象（证书/密钥）；留空则 TCP 监听为普通 DNS',
            area('tls', 2, '{"certificate": "...", "private_key": "..."}'))) +

        card('上游服务器', 'dns',
          '<p class="sheet-note">完整 <code>DnsServer</code> 数组：tag/type/server/server_port/detour/bind_interface/' +
          'inet4_bind_address/inet6_bind_address/strategy/timeout/path/predefined/inet4_range/inet6_range/' +
          'interface/headers/method/idle_timeout/tls/address。支持 udp/tcp/tls/https/quic/h3/hosts/local/fakeip。</p>' +
          area('servers', 8, '[{"tag":"cf","type":"https","server":"1.1.1.1","detour":"proxy"}]')) +

        card('服务器分组', 'split',
          '<p class="sheet-note">完整 <code>DnsGroupOptions</code> 数组：tag / servers[] / cache_capacity / strategy。规则可直接指向组 tag。</p>' +
          area('groups', 5, '[{"tag":"dns-remote","servers":["cf","google"],"strategy":"prefer_ipv4"}]')) +

        card('分流规则', 'split',
          '<p class="sheet-note">完整 <code>Rule</code> 数组，支持 domain/domain_suffix/domain_keyword/domain_regex/' +
          'geosite/geoip/ip_cidr/source_ip_cidr/query_type/process_name/port 等匹配字段，以及 server/outbound/' +
          'action/rewrite_ttl/disable_cache 等动作字段。</p>' +
          area('rules', 10, '[{"geosite":["cn"],"server":"dns-local"},{"domain_suffix":["google.com"],"server":"dns-remote"}]')) +

        card('默认上游', 'dns',
          row('最终服务器 <span class="chip chip-plain">final</span>',
            '所有规则未命中时使用的服务器/分组 tag；留空则不设置', input('final', 'dns-remote'))) +
      '</div>' +

      '<div data-role="json" style="display:none">' +
        card('原生 DNS 配置（JSON）', 'mixin',
          '<p class="sheet-note">直接编辑完整 <code>[dns]</code> 段的 JSON。保存前内核会用真实解析器校验，错误会明确提示且不会写入。</p>' +
          area('rawJson', 20, '{}')) +
      '</div>';

    const stateLine = ui.$('[data-role="state"]', root);
    const engineLine = ui.$('[data-role="engine"]', root);
    const notice = ui.$('[data-role="notice"]', root);
    const formBox = ui.$('[data-role="form"]', root);
    const jsonBox = ui.$('[data-role="json"]', root);
    const modeBtn = ui.$('[data-act="mode"]', root);
    const saveBtn = ui.$('[data-act="save"]', root);
    const K = function (key) { return ui.$('[data-k="' + key + '"]', root); };

    let baseDns = Object.assign({}, DEFAULT_DNS);
    let mode = 'form';
    let supported = [];

    function setSwitchByKey(key, on) {
      const node = K(key);
      if (node && node.getAttribute('role') === 'switch') {
        ui.setSwitch(node, !!on);
      }
    }
    function switchOn(key) {
      const node = K(key);
      return !!(node && node.getAttribute('role') === 'switch' && ui.isSwitchOn(node));
    }

    function fillForm(dns) {
      Object.keys(DEFAULT_DNS).forEach(function (key) {
        const node = K(key);
        if (!node) return;
        const value = dns[key];
        if (node.getAttribute('role') === 'switch') {
          setSwitchByKey(key, value === true || (value == null && DEFAULT_DNS[key] === true));
        } else if (node.tagName === 'SELECT') {
          node.value = value == null ? '' : String(value);
        } else {
          node.value = (value == null || value === '') ? '' :
            (typeof value === 'object' ? nice(value) : String(value));
        }
      });
    }

    function showNotice(msg, kind) {
      if (!msg) { notice.style.display = 'none'; return; }
      notice.style.display = '';
      notice.className = 'callout ' + (kind || 'warn');
      notice.innerHTML = esc(msg);
    }

    api.dnsRaw().then(function (data) {
      const dns = data.dns || {};
      baseDns = Object.assign({}, DEFAULT_DNS, dns);
      supported = Array.isArray(data.supported) ? data.supported : [];
      fillForm(baseDns);
      K('rawJson').value = nice(baseDns);
      stateLine.textContent = data.running
        ? '内核运行中 · 保存后自动重载生效'
        : '内核未运行 · 保存后下次启动生效';
      engineLine.innerHTML = '<span class="chip ' + (data.running ? 'is-ok' : 'is-warn') + '">' +
        (data.running ? 'DNS 引擎运行中' : 'DNS 引擎未启用') + '</span>' +
        '<span class="muted">支持类型：' + esc(supported.join(' / ')) + '</span>';
    }).catch(function (error) {
      stateLine.textContent = '读取失败：' + (error.message || error);
      showNotice('无法读取原生 DNS 配置，请确认内核 API 可达', 'warn');
    });

    modeBtn.addEventListener('click', function () {
      if (mode === 'form') {
        // Form → JSON: serialize current form so nothing is lost.
        try {
          const dns = collectForm();
          K('rawJson').value = nice(dns);
          mode = 'json';
          formBox.style.display = 'none';
          jsonBox.style.display = '';
          modeBtn.textContent = '切换到表单';
          showNotice('', '');
        } catch (e) { showNotice(e.message, 'warn'); }
      } else {
        // JSON → Form: parse first so invalid JSON never wipes the form.
        try {
          const dns = parseJson(K('rawJson').value, 'JSON 配置');
          if (!dns || typeof dns !== 'object' || Array.isArray(dns)) {
            throw new Error('JSON 顶层必须是对象');
          }
          fillForm(Object.assign({}, DEFAULT_DNS, dns));
          mode = 'form';
          jsonBox.style.display = 'none';
          formBox.style.display = '';
          modeBtn.textContent = '切换到 JSON';
          showNotice('', '');
        } catch (e) { showNotice(e.message, 'warn'); }
      }
    });

    function collectForm() {
      const num = function (v) {
        const s = String(v == null ? '' : v).trim();
        if (!s) return null;
        const n = Number(s);
        return Number.isFinite(n) ? n : s;
      };
      const dns = {};
      dns.strategy = K('strategy').value || null;
      dns.timeout = K('timeout').value.trim() || null;
      dns.independent_cache = switchOn('independent_cache');
      dns.disable_cache = switchOn('disable_cache');
      dns.disable_expire = switchOn('disable_expire');
      dns.cache_capacity = num(K('cache_capacity').value);
      dns.reverse_mapping = switchOn('reverse_mapping');
      dns.client_subnet = K('client_subnet').value.trim() || null;
      dns.public_dns_fallback = switchOn('public_dns_fallback');
      dns.proxy_server_nameserver_fallback = switchOn('proxy_server_nameserver_fallback');
      dns.proxy_server_nameserver = parseJson(K('proxy_server_nameserver').value, 'proxy_server_nameserver') || [];
      dns.optimistic = parseJson(K('optimistic').value, 'optimistic');
      dns.prewarm = parseJson(K('prewarm').value, 'prewarm');
      dns.auto_listen = switchOn('auto_listen');
      dns.listen = K('listen').value.trim() || null;
      dns.listen_port = num(K('listen_port').value);
      dns.udp = switchOn('udp');
      dns.tcp = switchOn('tcp');
      dns.doh_listen = K('doh_listen').value.trim() || null;
      dns.doh_listen_port = num(K('doh_listen_port').value);
      dns.doh_path = K('doh_path').value.trim() || null;
      dns.tls = parseJson(K('tls').value, 'tls');
      dns.servers = parseJson(K('servers').value, 'servers') || [];
      dns.groups = parseJson(K('groups').value, 'groups') || [];
      dns.rules = parseJson(K('rules').value, 'rules') || [];
      dns.final = K('final').value.trim() || null;
      return dns;
    }

    saveBtn.addEventListener('click', function () {
      let dns;
      try {
        dns = mode === 'json'
          ? parseJson(K('rawJson').value, 'JSON 配置')
          : collectForm();
        if (!dns || typeof dns !== 'object' || Array.isArray(dns)) {
          throw new Error('配置顶层必须是对象');
        }
      } catch (e) {
        showNotice(e.message, 'warn');
        ui.toast(e.message, 'error');
        return;
      }
      saveBtn.disabled = true;
      api.saveDnsRaw({ dns: dns }).then(function (reply) {
        showNotice('', '');
        baseDns = Object.assign({}, DEFAULT_DNS, dns);
        const restarting = reply && (reply.restarting || reply.restartRequired);
        ui.toast(restarting ? '已保存，内核正在重载' : 'DNS 原生配置已保存', 'ok');
      }).catch(function (error) {
        showNotice('保存失败：' + (error.message || error), 'warn');
        ui.toast('保存失败：' + (error.message || error), 'error');
      }).then(function () { saveBtn.disabled = false; });
    });

    return root;
  }

  window.ANOVEXViews = window.ANOVEXViews || {};
  window.ANOVEXViews.dnsNative = dnsNative;
})();
