/* Demo backend used by ?mock=1 — mirrors the Go service's JSON contract. */
window.ANOVEXMock = (function () {
  'use strict';

  const KB = 1024;
  const MB = KB * 1024;
  const GB = MB * 1024;

  const state = {
    running: true,
    mode: 'rule',
    systemProxy: true,
    tun: false,
    allowLan: true,
    ipv6: true,
    mixedPort: 7890,
    socksPort: 7891,
    httpPort: 7892,
    logLevel: 'info',
    coreType: 'anovex',
    coreVersion: '1.0.0-anovex',
    dnsMode: 'fake-ip',
    tunStack: 'mixed',
    firewallBackend: 'nftables',
    updateState: 'idle',
    updateCore: 'anovex',
    startedAt: Date.now() - 1000 * 60 * 48,
    upRate: 42 * KB,
    downRate: 1.4 * MB,
    upTotal: 440.5 * MB,
    downTotal: 5.3 * GB,
    history: []
  };

  for (let i = 0; i < 40; i += 1) {
    const wobble = 0.55 + 0.45 * Math.sin(i / 3.1);
    state.history.push({ up: 18 * KB * wobble, down: 900 * KB * wobble });
  }

  const profiles = [
    {
      id: 'p1', name: 'ONPIXEL', type: 'url',
      url: 'https://sub.example.com/api/v1/client/subscribe?token=demo',
      updatedAt: '刚刚', expireDays: 184, usedShare: 0.37,
      used: '1.3 GB', total: '600 GB', proxies: 128, groups: 4, rules: 921, active: true
    },
    {
      id: 'p2', name: '本地备份', type: 'file', url: '/etc/anovex/backup.yaml',
      updatedAt: '昨天', expireDays: 0, usedShare: 0,
      used: '0 B', total: '0 B', proxies: 42, groups: 3, rules: 318, active: false
    }
  ];

  const groups = [
    {
      name: '节点选择', type: 'select', now: '自动选择', timeout: 0,
      nodes: [
        { name: '香港 01 · IPLC', type: 'vmess', delay: 42, country: 'HK' },
        { name: '日本 02 · BGP', type: 'vless', delay: 68, country: 'JP' },
        { name: '新加坡 03 · 中转', type: 'trojan', delay: 91, country: 'SG' },
        { name: '美国 04 · 家宽', type: 'hysteria2', delay: 0, country: 'US' },
        { name: '自动选择', type: 'url-test', delay: 42, country: '' }
      ]
    },
    {
      name: '自动选择', type: 'url-test', now: '香港 01 · IPLC', timeout: 0,
      nodes: [
        { name: '香港 01 · IPLC', type: 'vmess', delay: 42, country: 'HK' },
        { name: '日本 02 · BGP', type: 'vless', delay: 68, country: 'JP' },
        { name: '新加坡 03 · 中转', type: 'trojan', delay: 91, country: 'SG' }
      ]
    },
    {
      name: '负载均衡', type: 'load-balance', now: '4 个节点', timeout: 1,
      nodes: [
        { name: '香港 01 · IPLC', type: 'vmess', delay: 42, country: 'HK' },
        { name: '日本 02 · BGP', type: 'vless', delay: 68, country: 'JP' },
        { name: '新加坡 03 · 中转', type: 'trojan', delay: 91, country: 'SG' },
        { name: '美国 04 · 家宽', type: 'hysteria2', delay: 0, country: 'US' }
      ]
    },
    {
      name: '故障转移', type: 'fallback', now: '美国 04 · 家宽', timeout: 2,
      nodes: [
        { name: '美国 04 · 家宽', type: 'hysteria2', delay: 176, country: 'US' },
        { name: '香港 01 · IPLC', type: 'vmess', delay: 42, country: 'HK' }
      ]
    }
  ];

  const services = [
    { label: 'Google', delay: 187, ok: true },
    { label: 'Cloudflare', delay: 112, ok: true },
    { label: 'GitHub', delay: 238, ok: true },
    { label: 'Telegram', delay: 0, ok: false }
  ];

  const hosts = [
    ['www.bilibili.com', 443, 'DIRECT', '国内直连'],
    ['api.github.com', 443, '节点选择', '规则匹配'],
    ['www.youtube.com', 443, '节点选择', 'GEOSITE'],
    ['api.openai.com', 443, '自动选择', 'DOMAIN-SUFFIX'],
    ['cdn.jsdelivr.net', 443, '负载均衡', 'GEOIP'],
    ['music.163.com', 443, 'DIRECT', '国内直连'],
    ['steamcdn-a.akamaihd.net', 443, '负载均衡', 'MATCH'],
    ['registry.npmjs.org', 443, '节点选择', 'DOMAIN-KEYWORD']
  ];

  let connections = [];
  let logs = [];
  let dnsQueries = [];

  function pick(list) { return list[Math.floor(Math.random() * list.length)]; }
  function randomIp() {
    return '104.' + (16 + Math.floor(Math.random() * 40)) + '.' + Math.floor(Math.random() * 255) + '.' + Math.floor(Math.random() * 255);
  }

  function seedConnection(index) {
    const host = hosts[index % hosts.length];
    const start = Date.now() - Math.floor(Math.random() * 600000);
    return {
      id: 'c' + start + '-' + index,
      host: host[0], port: host[1], rule: host[3], chain: host[2],
      source: '192.0.2.' + (2 + (index % 20)),
      up: Math.floor(Math.random() * 8 * MB),
      down: Math.floor(Math.random() * 60 * MB),
      startTime: start,
      network: 'tcp',
      process: pick(['chrome.exe', 'Clash', 'Telegram', 'curl', 'Steam'])
    };
  }

  for (let i = 0; i < 7; i += 1) connections.push(seedConnection(i));

  const logSeed = [
    ['info', 'Start initial configuration in progress'],
    ['info', 'GeoSite loaded: geosite.dat'],
    ['info', 'Rule set loaded: cn-domain (18432 rules)'],
    ['info', '[TCP] www.bilibili.com:443 --> DIRECT'],
    ['info', '[TCP] api.github.com:443 --> 香港 01 · IPLC'],
    ['warning', '延迟测试失败: 美国 04 · 家宽'],
    ['info', 'DNS query api.github.com resolved by dns.google'],
    ['info', '[UDP] 192.0.2.12:5353 --> dns.google'],
    ['error', 'proxy 美国 04 · 家宽: dial tcp timeout'],
    ['info', 'Rule set updated: geosite-cn']
  ];

  function seedLogs() {
    const now = Date.now();
    logs = logSeed.map(function (item, index) {
      return { time: now - (logSeed.length - index) * 7000, level: item[0], message: item[1] };
    });
  }

  function seedDns() {
    // Schema must match the DNS query log page (domain/qtype/origin/...),
    // times in seconds.
    const now = Math.floor(Date.now() / 1000);
    const seeds = [
      ['node-02.example.net', 'A', '代理', '203.0.113.20, 203.0.113.21', 'https://203.0.113.10:8443/dns-query/abcd', 34, false],
      ['edge.example.net', 'A', '直连', '198.51.100.50', 'udp://8.8.4.4:53', 21, false],
      ['www.gstatic.com', 'A', '缓存', '198.18.0.4', '', 0, true],
      ['www.cloudflare.com', 'AAAA', '其他', '2606:4700::6810:7b60', 'udp://223.5.5.5:53', 35, false]
    ];
    dnsQueries = seeds.map(function (item, index) {
      return {
        time: now - (index + 1) * 3,
        domain: item[0], qtype: item[1], origin: item[2],
        result: item[3], source: item[4], elapsed: item[5], cached: item[6]
      };
    });
  }

  seedLogs();
  seedDns();

  function tick() {
    if (!state.running) {
      state.upRate = 0;
      state.downRate = 0;
    } else {
      state.upRate = Math.min(2.5 * MB, Math.max(2 * KB, state.upRate * (0.88 + Math.random() * 0.26)));
      state.downRate = Math.min(18 * MB, Math.max(24 * KB, state.downRate * (0.88 + Math.random() * 0.3)));
      if (Math.random() > 0.96) state.downRate = (1.2 + Math.random() * 2) * MB;
      state.upTotal += state.upRate;
      state.downTotal += state.downRate;
    }
    state.history.push({ up: state.upRate, down: state.downRate });
    if (state.history.length > 40) state.history.shift();

    if (logs.length) {
      const last = logs[logs.length - 1].time;
      if (Date.now() - last > 4200 && state.running) {
        const host = pick(hosts);
        logs.push({
          time: Date.now(),
          level: Math.random() > 0.9 ? 'warning' : 'info',
          message: '[TCP] ' + host[0] + ':' + host[1] + ' --> ' + host[2]
        });
        if (logs.length > 200) logs.shift();
      }
    }
    if (dnsQueries.length && Math.random() > 0.7) {
      const host = pick(hosts);
      dnsQueries.unshift({
        time: Math.floor(Date.now() / 1000), domain: host[0], qtype: 'A',
        origin: '代理', result: '203.0.113.' + (2 + Math.floor(Math.random() * 200)),
        source: 'https://223.5.5.5/dns-query', elapsed: 8 + Math.floor(Math.random() * 60), cached: false
      });
      if (dnsQueries.length > 60) dnsQueries.pop();
    }
    if (state.running && Math.random() > 0.72) {
      connections.unshift(seedConnection(Math.floor(Math.random() * 100)));
      if (connections.length > 24) connections.pop();
    }
    connections.forEach(function (item) {
      if (state.running) {
        item.up += Math.floor(Math.random() * 4096);
        item.down += Math.floor(Math.random() * 32768);
      }
    });
  }

  // Only advance the mock world when mock mode is actually on (?mock=1):
  // the unconditional timer used to idle-spin on every production load.
  if (window.ANOVEXConfig && window.ANOVEXConfig.mock) {
    window.setInterval(tick, 1000);
  }

  function clone(value) { return JSON.parse(JSON.stringify(value)); }

  function uptime() { return state.running ? (Date.now() - state.startedAt) / 1000 : 0; }

  function traffic() {
    const peakUp = Math.max.apply(null, state.history.map(function (i) { return i.up; }));
    const peakDown = Math.max.apply(null, state.history.map(function (i) { return i.down; }));
    return {
      up: state.upRate, down: state.downRate,
      upRate: state.upRate, downRate: state.downRate,
      peakUp: peakUp, peakDown: peakDown,
      totalUp: state.upTotal, totalDown: state.downTotal,
      history: {
        up: state.history.map(function (i) { return i.up; }),
        down: state.history.map(function (i) { return i.down; })
      }
    };
  }

  function status() {
    const active = profiles.find(function (p) { return p.active; }) || profiles[0];
    return Promise.resolve(clone({
      running: state.running,
      version: '0.9.3',
      uptime: uptime(),
      mode: state.mode,
      outboundIp: '203.0.113.62',
      ipv4: '203.0.113.62',
      ipv6: '2001:db8::62',
      countryCode: 'HK',
      organization: 'EXAMPLE NETWORK LTD',
      quality: { type: '商业', level: '质量优' },
      localIp: '192.0.2.177',
      mixedPort: state.mixedPort,
      socksPort: state.socksPort,
      httpPort: state.httpPort,
      systemProxy: state.systemProxy,
      tun: state.tun,
      allowLan: state.allowLan,
      ipv6Enabled: state.ipv6,
      logLevel: state.logLevel,
      coreType: state.coreType,
      coreVersion: state.coreVersion,
      dnsMode: state.dnsMode,
      tunStack: state.tunStack,
      firewallBackend: state.firewallBackend,
      traffic: traffic(),
      memory: {
        rss: 61.4 * MB, app: 61.4 * MB, core: 0,
        process: { rss: 61.4 * MB, vsz: 812 * MB, threads: 12 },
        system: {
          total: 512 * MB, used: 322 * MB, available: 190 * MB, free: 41 * MB,
          buffers: 8.2 * MB, cached: 141 * MB, swapTotal: 0, swapUsed: 0, usedPercent: 62.9
        }
      },
      services: services,
      stats: { connections: connections.length, requests: connections.length * 3 + 12, dns: dnsQueries.length },
      profile: active,
      proxyGroups: {
        count: groups.length,
        timeout: groups.reduce(function (n, g) { return n + (g.timeout || 0); }, 0),
        groups: groups.map(function (g) { return { name: g.name, type: g.type, now: g.now, count: g.nodes.length }; })
      }
    }));
  }

  function nodeList() {
    const seen = {};
    const nodes = [];
    groups.forEach(function (group) {
      group.nodes.forEach(function (node) {
        if (seen[node.name]) { seen[node.name].groups.push(group.name); return; }
        const copy = Object.assign({}, node, { group: group.name, groups: [group.name] });
        seen[node.name] = copy;
        nodes.push(copy);
      });
    });
    return nodes;
  }

  return {
    /* ---- platform features added in the alignment round ---- */
    rules: function () {
      return Promise.resolve({ rules: [
        { type: 'GEOSITE', payload: 'youtube', proxy: '节点选择' },
        { type: 'DOMAIN-SUFFIX', payload: 'example.com', proxy: 'DIRECT' },
        { type: 'MATCH', payload: '', proxy: 'DIRECT' }
      ] });
    },
    ruleProviders: function () {
      return Promise.resolve({ running: true, providers: [
        { name: 'cn-domain', type: 'Rule', vehicleType: 'HTTP', behavior: 'domain', ruleCount: 1200, updatedAt: '2026-11-19T08:00:00Z' },
        { name: 'private', type: 'Rule', vehicleType: 'File', behavior: 'classical', ruleCount: 12, updatedAt: '' }
      ] });
    },
    updateRuleProvider: function () { return Promise.resolve({ ok: true }); },
    providers: function () {
      return Promise.resolve({ providers: {
        'airport-sub': { type: 'Proxy', vehicleType: 'HTTP', count: 42, updatedAt: '2026-11-19T08:00:00Z' }
      } });
    },
    proxyProviders: function () { return this.providers(); },
    updateProxyProvider: function () { return Promise.resolve({ ok: true }); },
    geoUpdate: function () { return Promise.resolve({ ok: true }); },
    mixin: function () { return Promise.resolve({ text: state.mixinText || '', enabled: !!(state.mixinText || '').trim() }); },
    saveMixin: function (body) { state.mixinText = (body && body.text) || ''; return Promise.resolve({ ok: true }); },
    validateConfig: function () {
      return Promise.resolve({ base: { ok: true, errors: [], warnings: [] }, merged: { ok: true, errors: [], warnings: [] }, mixinKeys: [], preview: 'mode: rule\n' });
    },
    profileRaw: function (id) { return Promise.resolve({ text: '# mock raw config for ' + id + '\nmode: rule\n' }); },
    saveProfileRaw: function () { return Promise.resolve({ ok: true }); },
    dnsConfig: function () {
      return Promise.resolve({ running: true, dns: {
        enable: true, 'enhanced-mode': state.dnsMode, 'fake-ip-range': '198.18.0.1/16',
        'fake-ip-filter': ['*.lan'], nameserver: ['https://223.5.5.5/dns-query'],
        'default-nameserver': ['223.5.5.5'], fallback: ['https://1.1.1.1/dns-query'],
        'proxy-server-nameserver': ['https://223.5.5.5/dns-query'], 'direct-nameserver': ['223.5.5.5'],
        'fallback-filter': { geoip: true, 'geoip-code': 'CN', ipcidr: ['240.0.0.0/4'], domain: [] },
        'nameserver-policy': { 'geosite:cn': ['223.5.5.5'] }, ipv6: false,
        listen: '127.0.0.1', listen_port: 1053, listening: true
      } });
    },
    dnsLan: function () {
      return Promise.resolve({ supported: true, enabled: !!state.dnsLan, engineListen: '127.0.0.1:1053',
        engineUpstream: '127.0.0.1#1053', note: state.dnsLan ? '内网查询已进入 DNS 引擎' : '仅演示数据' });
    },
    setDnsLan: function (body) {
      state.dnsLan = !!(body && body.enabled);
      return window.ANOVEXMock.dnsLan();
    },
    probeDirect: function (body) {
      const mode = (body && body.mode) || 'https';
      if (mode === 'dns') {
        return Promise.resolve({
          mode: 'dns', target: body.target, qtype: body.qtype || 'A', rcode: 0,
          dnsServer: body.dnsServer || '127.0.0.1:1053', resolvedIp: '203.0.113.10',
          dnsMs: 12.4, totalMs: 12.4,
          nativeResult: {
            records: ['A 203.0.113.10', 'A 203.0.113.11'], server: body.dnsServer || '127.0.0.1:1053',
            transport: 'udp', samples: 1, sent: 1, received: 1, loss: 0
          },
          error: null
        });
      }
      return Promise.resolve({
        resolvedIp: '198.51.100.7', dnsMs: 9.2, tcpMs: 18.6,
        tlsMs: mode === 'tcp' || mode === 'icmp' ? null : 41.3,
        ttfbMs: mode === 'https' || mode === 'http' ? 55.1 : null,
        totalMs: 68.4, httpStatus: mode === 'https' || mode === 'http' ? 204 : null,
        nativeResult: { records: [], samples: 1, sent: 1, received: 1, loss: 0, redirects: 0 },
        error: null
      });
    },
    acl: function () {
      return Promise.resolve({ acl: state.acl || { mode: 'all', ips: [], macs: [], bypassCidrs: [], bypassPorts: [], localTakeover: true }, takeover: 'off', applies: false, note: '' });
    },
    saveAcl: function (body) { state.acl = body; return Promise.resolve({ ok: true, acl: body, reapplied: false, detail: 'mock' }); },
    backupList: function () { return Promise.resolve({ snapshots: state.backups || [] }); },
    backupCreate: function () {
      state.backups = state.backups || [];
      const name = 'manual-' + Date.now() + '.tar.gz';
      state.backups.unshift({ name: name, size: 2048, createdAt: Math.floor(Date.now() / 1000) });
      return Promise.resolve({ ok: true, name: name });
    },
    backupDelete: function (name) {
      state.backups = (state.backups || []).filter(function (b) { return b.name !== name; });
      return Promise.resolve({ ok: true });
    },
    backupRestore: function () { return Promise.resolve({ ok: true }); },
    backupUpload: function () { return Promise.resolve({ ok: true }); },
    backupDownload: function () { return Promise.resolve(new Blob(['mock'], { type: 'application/gzip' })); },
    status: status,
    memory: function () {
      return status().then(function (value) { return clone(value.memory); });
    },
    profiles: function () { return Promise.resolve(clone(profiles)); },
    proxies: function () {
      return Promise.resolve({
        groups: groups.map(function (g) { return Object.assign(clone(g), { count: g.nodes.length }); }),
        nodes: clone(nodeList())
      });
    },
    connections: function () {
      return Promise.resolve(clone(connections.map(function (item) {
        return Object.assign({}, item, { duration: (Date.now() - item.startTime) / 1000 });
      })));
    },
    logs: function () { return Promise.resolve(clone(logs)); },
    config: function () {
      return Promise.resolve(clone({
        mode: state.mode, mixedPort: state.mixedPort, socksPort: state.socksPort,
        httpPort: state.httpPort, systemProxy: state.systemProxy, tun: state.tun,
        allowLan: state.allowLan, ipv6: state.ipv6, logLevel: state.logLevel,
        coreType: state.coreType, dnsMode: state.dnsMode, tunStack: state.tunStack,
        firewallBackend: state.firewallBackend,
        dns: {
          enable: true,
          'enhanced-mode': state.dnsMode,
          nameserver: ['https://223.5.5.5/dns-query', 'https://doh.pub/dns-query'],
          'default-nameserver': ['223.5.5.5', '119.29.29.29'],
          'fake-ip-range': '198.18.0.1/16',
          'fake-ip-filter': ['*.lan', '*.local']
        }
      }));
    },
    version: function () { return Promise.resolve({ version: '0.9.3', core: 'v1.19.33' }); },
    dnsQueries: function () { return Promise.resolve(clone(dnsQueries)); },
    dnsUpstreams: function () {
      return Promise.resolve({
        total: dnsQueries.length * 7,
        cacheHitRatio: 0.463,
        upstreams: [
          { tag: 'https://203.0.113.10:8443/dns-query', queries: 214, failures: 1, cacheHits: 88, avgLatencyMs: 34, maxLatencyMs: 121, successRatio: 0.995 },
          { tag: 'udp://223.5.5.5:53', queries: 96, failures: 0, cacheHits: 41, avgLatencyMs: 18, maxLatencyMs: 66, successRatio: 1 }
        ],
        topDomains: [
          { name: 'www.gstatic.com', count: 31 },
          { name: 'node-02.example.net', count: 18 },
          { name: 'edge.example.net', count: 11 },
          { name: 'www.cloudflare.com', count: 7 }
        ]
      });
    },
    systemProxy: function () {
      return Promise.resolve({
        backend: 'anovex',
        mixed_port: 7892,
        clash_api_port: 9097,
        tun_name: '',
        routing_mode: 'rule',
        ipv6_support: false,
        running: true,
        read_only: true,
        source: 'mock'
      });
    },
    proxyStatus: function () {
      return Promise.resolve({
        enabled: !!state.proxyTakeover,
        rulesActive: !!state.proxyTakeover,
        lanInterface: 'br-lan',
        dnsPort: 1053,
        redirPort: 7893,
        tproxyPort: 7894
      });
    },
    proxyToggle: function (action) {
      state.proxyTakeover = action === 'start';
      return Promise.resolve({ ok: true, action: action });
    },
    importProfile: function (payload) {
      const link = typeof payload === 'string' ? payload : (payload && payload.url) || '';
      const profile = {
        id: 'p' + Date.now(), name: link.split('/').pop() || '新订阅', type: 'url', url: link,
        updatedAt: '刚刚', expireDays: 0, usedShare: 0, used: '0 B', total: '0 B',
        proxies: 0, groups: 0, rules: 0, active: false
      };
      profiles.push(profile);
      return Promise.resolve(clone(profile));
    },
    applyProfile: function (id) {
      profiles.forEach(function (p) { p.active = p.id === id; });
      return Promise.resolve({ ok: true, id: id });
    },
    deleteProfile: function (id) {
      const index = profiles.findIndex(function (p) { return p.id === id; });
      if (index >= 0) profiles.splice(index, 1);
      return Promise.resolve({ ok: true, id: id });
    },
    selectProxy: function (payload) {
      const group = groups.find(function (g) { return g.name === (payload && payload.group); });
      if (group) group.now = payload.name;
      return Promise.resolve({ ok: true });
    },
    testDelay: function (payload) {
      const name = typeof payload === 'string' ? payload : (payload && payload.name) || '';
      const value = 24 + Math.floor(Math.random() * 180);
      groups.forEach(function (group) {
        group.nodes.forEach(function (node) {
          if (node.name === name) node.delay = value;
        });
      });
      return Promise.resolve({ name: name, value: value });
    },
    testGroupDelay: function (payload) {
      const group = (payload && payload.group) || '';
      const delays = {};
      const target = groups.find(function (g) { return g.name === group; });
      (target ? target.nodes : []).forEach(function (node) {
        const value = 20 + Math.floor(Math.random() * 220);
        node.delay = value;
        delays[node.name] = value;
      });
      return Promise.resolve(delays);
    },
    updateProfile: function (id) {
      const item = profiles.find(function (p) { return p.id === id; });
      if (item) item.updatedAt = '刚刚';
      return Promise.resolve({ ok: true, id: id });
    },
    editProfile: function (id, patch) {
      const item = profiles.find(function (p) { return p.id === id; });
      if (item && patch) {
        if (patch.name) item.name = patch.name;
        if (patch.url) item.url = patch.url;
        if (patch.interval != null) item.interval = patch.interval;
      }
      return Promise.resolve({ ok: true, id: id });
    },
    dnsResolve: function (name, type) {
      const answer = (String(name || '').indexOf('198.18.') === 0)
        ? []
        : [{ data: '198.18.0.' + (2 + Math.floor(Math.random() * 200)) }, { data: '2606:4700::1111' }];
      return Promise.resolve({ name: name, type: type || 'A', answer: answer });
    },
    closeConnection: function (id) {
      connections = connections.filter(function (item) { return item.id !== id; });
      return Promise.resolve({ ok: true, id: id });
    },
    flushDns: function () {
      dnsQueries = [];
      return Promise.resolve({ ok: true });
    },
    saveConfig: function (patch) {
      if (patch && typeof patch === 'object') {
        if (patch.mode) state.mode = patch.mode;
        if (patch.mixedPort) state.mixedPort = Number(patch.mixedPort);
        if (patch.socksPort) state.socksPort = Number(patch.socksPort);
        if (patch.httpPort) state.httpPort = Number(patch.httpPort);
        if (typeof patch.systemProxy === 'boolean') state.systemProxy = patch.systemProxy;
        if (typeof patch.tun === 'boolean') state.tun = patch.tun;
        if (typeof patch.allowLan === 'boolean') state.allowLan = patch.allowLan;
        if (typeof patch.ipv6 === 'boolean') state.ipv6 = patch.ipv6;
        if (patch.logLevel) state.logLevel = patch.logLevel;
        if (patch.tunStack) state.tunStack = patch.tunStack;
        if (patch.dns && patch.dns['enhanced-mode']) state.dnsMode = patch.dns['enhanced-mode'];
      }
      return Promise.resolve({ ok: true });
    },
    /* The transparent-proxy mode switch. Without this mock entry the
     * `?mock` demo fell through to `live()` and issued a REAL request to
     * the backend, so the demo could change the live proxy mode. */
    proxyMode: function (body) {
      if (body && body.mode) state.mode = body.mode;
      return Promise.resolve({ ok: true, mode: state.mode });
    },
    /* The diagnostics export. Same problem as proxyMode: the demo used to
     * reach the real backend. */
    diagnostics: function () {
      return Promise.resolve({
        text: 'anovex diagnostics (demo data)\n' +
              'core: anovex\n' +
              'running: ' + (state.running ? 'yes' : 'no') + '\n'
      });
    },
    service: function (action) {
      if (action === 'start') { state.running = true; state.startedAt = Date.now(); }
      if (action === 'stop') state.running = false;
      if (action === 'restart') { state.running = true; state.startedAt = Date.now(); }
      return Promise.resolve({ ok: true, action: action || 'start' });
    },
    coreInfo: function () {
      return Promise.resolve({
        active: 'anovex',
        core: 'anovex',
        coreType: 'anovex',
        coreVersion: state.coreVersion,
        displayName: 'ANOVEX',
        available: ['anovex']
      });
    },
    coreUpdate: function () {
      return Promise.reject(new Error('ANOVEX 内核请通过 Release 产物更新'));
    },
    coreUpdateStatus: function () {
      return Promise.resolve({
        state: 'idle',
        core_type: 'anovex',
        core_version: state.coreVersion,
        log: ''
      });
    },
    warpStatus: function () {
      return Promise.resolve({
        supported: true,
        registration_api: 'https://api.devices.cloudflare.com/v0a4005/reg',
        data_plane: 'wireguard',
        registered: false,
        account: null
      });
    },
    warpAccount: function (body) {
      const account = {
        id: 'demo-device-id',
        token: 'demo-token-not-a-secret',
        private_key: 'ZGVtby1wcml2YXRlLWtleS1ub3QtYS1zZWNyZXQAAAA=',
        peer_public_key: 'ZGVtby1wZWVyLXB1YmxpYy1rZXktbm90LWEtc2VjcmV0AAAA',
        ipv4: '172.16.0.2',
        ipv6: ''
      };
      return Promise.resolve({ account: account, redacted: { id: account.id, registered: true } });
    },
    warpAccountLoad: function (body) {
      return Promise.resolve({ ok: true, mocked: true });
    },
    warpEndpoints: function () {
      const endpoints = [
        { host: '162.159.192.1', port: 2408, network: 'ipv4' },
        { host: '188.114.96.5', port: 2408, network: 'ipv4' },
        { host: '162.159.195.192', port: 500, network: 'ipv4' }
      ];
      return Promise.resolve({ endpoints: endpoints, count: endpoints.length });
    },
    warpConfig: function (body) {
      const account = (body && body.account) || {};
      const endpoint = (body && body.endpoint) || { host: '162.159.192.1', port: 2408 };
      return Promise.resolve({
        toml: '[[outbounds]]\ntag = "warp"\ntype = "wireguard"\npeer_endpoint = "' +
          endpoint.host + ':' + endpoint.port + '"\nmtu = 1280\n',
        tag: (body && body.tag) || 'warp',
        endpoint: endpoint.host + ':' + endpoint.port,
        mtu: (body && body.mtu) || 1280
      });
    },
    coreSwitch: function () {
      // ANOVEX ships a single built-in core — no switching is possible.
      return Promise.reject(new Error('ANOVEX 为内置单内核，无需切换'));
    }
  };
})();
