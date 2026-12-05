/* ANOVEX WebUI — API client. One method per backend contract endpoint. */
window.ANOVEXAPI = (function () {
  'use strict';

  const cfg = window.ANOVEXConfig;
  const mock = window.ANOVEXMock;

  /* One prompt at a time: REST, WebSocket and binary transfers all funnel
   * through the same 401 handler, so a parallel burst asks only once. */
  const auth = {
    pending: null,
    ask: function (reason) {
      if (auth.pending) return auth.pending;
      const flow = new Promise(function (resolve) {
        if (!window.ANOVEXUI || !window.ANOVEXUI.promptSecret) {
          resolve(false);
          return;
        }
        window.ANOVEXUI.promptSecret(reason).then(function (secret) {
          if (!secret) {
            resolve(false);
            return;
          }
          cfg.secret = secret;
          try { window.sessionStorage.setItem('anovex.secret', secret); } catch (error) { /* ignore */ }
          resolve(true);
        });
      });
      auth.pending = flow;
      flow.then(function () { auth.pending = null; }, function () { auth.pending = null; });
      return flow;
    }
  };
  window.ANOVEXAuth = auth;

  function url(path) {
    return cfg.apiBase.replace(/\/$/, '') + path;
  }

  function withTimeout(ms) {
    const controller = new AbortController();
    const timer = window.setTimeout(function () { controller.abort(); }, ms);
    return { signal: controller.signal, done: function () { window.clearTimeout(timer); } };
  }

  async function request(path, options, attempt) {
    attempt = attempt || 0;
    /* Last line of defence for the demo mode: no request may leave the
     * browser while the mock backend is active. Without this a single
     * forgotten mock entry would talk to the live router. */
    if (cfg.mock) {
      return { ok: true, mocked: true };
    }
    const init = Object.assign({
      method: 'GET',
      headers: { Accept: 'application/json' },
      credentials: 'same-origin',
      cache: 'no-store'
    }, options || {});

    init.headers = Object.assign({}, init.headers);
    if (cfg.secret) init.headers['X-ANOVEX-Secret'] = cfg.secret;
    if (init.body && typeof init.body !== 'string') {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(init.body);
    }

    const guard = withTimeout(cfg.timeout);
    init.signal = guard.signal;
    let response;
    try {
      response = await fetch(url(path), init);
    } catch (error) {
      if (error && error.name === 'AbortError')
        throw new Error('请求超时，请检查后端是否可达');
      throw new Error('网络请求失败：' + (error && error.message ? error.message : String(error)));
    } finally {
      guard.done();
    }

    if (response.status === 404 && attempt < 1) {
      /* Served by uhttpd on :80: every API path 404s here. Move to the API
       * port once and retry, so the same page works from either origin. */
      const alt = (window.ANOVEXConfig && window.ANOVEXConfig.fallbackApiBase)
        ? window.ANOVEXConfig.fallbackApiBase() : '';
      if (alt && alt !== cfg.apiBase) {
        cfg.apiBase = alt;
        return request(path, options, attempt + 1);
      }
    }
    if (!response.ok) {
      if (response.status === 401) {
        /* Wrong or missing key is an auth problem, never "backend unreachable":
         * drop the stale key, ask again with an explicit reason, and only give
         * up after two attempts so a typos-heavy phone keyboard still works. */
        if (attempt < 2) {
          cfg.secret = '';
          try { window.sessionStorage.removeItem('anovex.secret'); } catch (error) { /* ignore */ }
          const ok = await auth.ask(attempt === 0
            ? '请输入 WebUI 登录密钥。'
            : '密钥错误，请重新输入。');
          if (ok) return request(path, options, attempt + 1);
        }
        const denied = new Error('密钥错误');
        denied.status = 401;
        denied.auth = true;
        throw denied;
      }
      let detail = response.statusText;
      try {
        const payload = await response.json();
        detail = payload.error || payload.message || detail;
      } catch (error) { /* keep statusText */ }
      const failure = new Error(String(detail || '请求失败'));
      failure.status = response.status;
      throw failure;
    }
    if (response.status === 204) return { ok: true };
    const text = await response.text();
    if (!text) return { ok: true };
    try {
      return JSON.parse(text);
    } catch (error) {
      throw new Error('响应不是合法 JSON');
    }
  }

  function live(method, path, body) {
    if (cfg.mock) {
      /* Demo mode must never touch the real backend. A method without a mock
       * implementation used to fall through to a live request, so the demo
       * could change the live proxy mode or pull the real configuration. */
      if (mock && typeof mock[method] === 'function') {
        return mock[method](body);
      }
      return Promise.resolve({ ok: true, mocked: true });
    }
    const options = { method: path.method || 'GET' };
    if (body !== undefined) options.body = body;
    return request(path.path || path, options);
  }

  return {
    url: url,
    request: request,
    status: function () { return live('status', '/status'); },
    refreshIpInfo: function () {
      return live('refreshIpInfo', { path: '/ipinfo/refresh', method: 'POST' });
    },
    memory: function () { return live('memory', '/memory'); },
    profiles: function () { return live('profiles', '/profiles'); },
    proxies: function () { return live('proxies', '/proxies'); },
    connections: function () { return live('connections', '/connections'); },
    logs: function () { return live('logs', '/logs'); },
    logsRaw: async function (retried) {
      if (cfg.mock) return '';
      const headers = { Accept: 'text/plain' };
      if (cfg.secret) headers['X-ANOVEX-Secret'] = cfg.secret;
      const response = await fetch(url('/logs/raw'), {
        method: 'GET',
        headers: headers,
        credentials: 'same-origin',
        cache: 'no-store'
      });
      if (response.status === 401 && !retried && await auth.ask('密钥错误，请重新输入。')) {
        return window.ANOVEXAPI.logsRaw(true);
      }
      if (!response.ok) throw new Error('获取原始日志失败 (' + response.status + ')');
      return response.text();
    },
    logsClear: function () { return live('logsClear', { path: '/logs/clear', method: 'POST' }); },
    tasks: function () { return live('tasks', '/tasks'); },
    taskGet: function (id) { return live('taskGet', '/tasks/' + encodeURIComponent(id)); },
    wsStats: function () { return live('wsStats', '/ws/stats'); },
    coreCapabilities: function () { return live('coreCapabilities', '/core/capabilities'); },
    config: function () { return live('config', '/config'); },
    version: function () { return live('version', '/version'); },
    rules: function () { return live('rules', '/rules'); },
    providers: function () { return live('providers', '/providers/proxies'); },
    proxyStatus: function () { return live('proxyStatus', '/proxy'); },
    proxyToggle: function (action) {
      return live('proxyToggle', { path: '/proxy/' + encodeURIComponent(action), method: 'POST' });
    },
    setProxyMode: function (mode) {
      return live('proxyMode', { path: '/proxy/mode', method: 'PUT' }, { mode: mode });
    },
    diagnostics: function () { return live('diagnostics', '/diagnostics'); },
    dnsResolve: function (name, type) {
      if (cfg.mock) {
        if (mock && typeof mock.dnsResolve === 'function') {
          return mock.dnsResolve(name, type);
        }
        return Promise.resolve({ name: name, type: type || 'A', answer: [] });
      }
      return request('/dns/resolve?name=' + encodeURIComponent(name) + '&type=' + encodeURIComponent(type || 'A'));
    },

    /* Live DNS query log — GET /dns/queries (backend distils the core debug
     * log; polling this endpoint is what keeps the capture armed). */
    dnsQueries: function () {
      if (cfg.mock && mock && typeof mock.dnsQueries === 'function') {
        return mock.dnsQueries();
      }
      return live('dnsQueries', '/dns/queries');
    },

    /* DNS engine observability — GET /dns/upstreams: per-upstream latency and
     * success stats, cache hit ratio and the hottest domains (AtomDNS-style
     * 排名). Client IPs are never exposed. */
    /* LAN DNS wiring — GET/POST /dns/lan (OpenWrt dnsmasq → engine). */
    dnsLan: function () {
      return live('dnsLan', '/dns/lan');
    },
    setDnsLan: function (enabled) {
      return live('setDnsLan', { path: '/dns/lan', method: 'POST' }, { enabled: !!enabled });
    },

    dnsUpstreams: function () {
      if (cfg.mock && mock && typeof mock.dnsUpstreams === 'function') {
        return mock.dnsUpstreams();
      }
      return live('dnsUpstreams', '/dns/upstreams');
    },

    systemProxy: function () {
      if (cfg.mock && mock && typeof mock.systemProxy === 'function') {
        return mock.systemProxy();
      }
      return live('systemProxy', '/system/proxy');
    },

    /* Core management lives on the same origin as the WebUI (anovex-api).
     * The rpcd ubus object remains for LuCI-side callers, but the WebUI must
     * not depend on a cross-origin /ubus that this origin does not serve. */
    coreInfo: function () {
      if (cfg.mock && mock && typeof mock.coreInfo === 'function') return mock.coreInfo();
      return live('coreInfo', '/core');
    },
    coreUpdate: function (core) {
      if (cfg.mock && mock && typeof mock.coreUpdate === 'function') return mock.coreUpdate(core);
      return live('coreUpdate', { path: '/core/update', method: 'POST' }, { core: core });
    },
    coreUpdateStatus: function () {
      if (cfg.mock && mock && typeof mock.coreUpdateStatus === 'function') return mock.coreUpdateStatus();
      return live('coreUpdateStatus', '/core/update/status');
    },
    warpStatus: function () { return live('warpStatus', '/warp/status'); },
    warpAccount: function (body) {
      return live('warpAccount', { path: '/warp/account', method: 'POST' }, body || {});
    },
    warpAccountLoad: function (path) {
      return live('warpAccountLoad', { path: '/warp/account/load', method: 'POST' }, { path: path });
    },
    warpEndpoints: function (ipv6, limit) {
      return live('warpEndpoints', '/warp/endpoints?ipv6=' + (ipv6 ? '1' : '0') + '&limit=' + (limit || 64));
    },
    warpConfig: function (body) {
      return live('warpConfig', { path: '/warp/config', method: 'POST' }, body);
    },
    coreSwitch: function (core) {
      if (cfg.mock && mock && typeof mock.coreSwitch === 'function') return mock.coreSwitch(core);
      return live('coreSwitch', { path: '/core/switch', method: 'POST' }, { core: core });
    },

    importProfile: function (profileUrl, userAgent) {
      const body = { url: profileUrl };
      if (userAgent) body.userAgent = userAgent;
      return live('importProfile', { path: '/profiles/import', method: 'POST' }, body);
    },
    importLocalProfile: function (name, text) {
      return live('importLocalProfile', { path: '/profiles/import-local', method: 'POST' }, { name: name, text: text });
    },
    updateAllProfiles: function () {
      return live('updateAllProfiles', { path: '/profiles/update-all', method: 'POST' });
    },
    updateProfile: function (id) {
      return live('updateProfile', { path: '/profiles/' + encodeURIComponent(id) + '/update', method: 'POST' });
    },
    editProfile: function (id, patch) {
      return live('editProfile', { path: '/profiles/' + encodeURIComponent(id), method: 'PATCH' }, patch);
    },
    applyProfile: function (id) {
      return live('applyProfile', { path: '/profiles/' + encodeURIComponent(id) + '/apply', method: 'POST' });
    },
    deleteProfile: function (id) {
      return live('deleteProfile', { path: '/profiles/' + encodeURIComponent(id), method: 'DELETE' });
    },
    selectProxy: function (group, name, extra) {
      const body = Object.assign({ group: group, name: name }, extra || {});
      return live('selectProxy', { path: '/proxies/select', method: 'POST' }, body);
    },
    testDelay: function (name, group) {
      const body = group ? { name: name, group: group } : { name: name };
      return live('testDelay', { path: '/proxies/delay', method: 'POST' }, body);
    },
    testGroupDelay: function (group) {
      return live('testGroupDelay', { path: '/proxies/group-delay', method: 'POST' }, { group: group });
    },
    probeCapabilities: function () {
      return live('probeCapabilities', { path: '/probe/capabilities', method: 'GET' });
    },
    probeBatch: function (body) {
      return live('probeBatch', { path: '/probe/batch', method: 'POST' }, body);
    },
    probeCancel: function (taskId) {
      return live('probeCancel', { path: '/probe/cancel', method: 'POST' }, taskId ? { taskId: taskId } : {});
    },
    probeDirect: function (body) {
      return live('probeDirect', { path: '/probe/direct', method: 'POST' }, body);
    },
    closeConnection: function (id) {
      return live('closeConnection', { path: '/connections/' + encodeURIComponent(id), method: 'DELETE' });
    },
    flushDns: function () { return live('flushDns', { path: '/dns/flush', method: 'POST' }); },
    saveConfig: function (patch) { return live('saveConfig', { path: '/config', method: 'PUT' }, patch); },
    configSections: function () { return live('configSections', '/config/sections'); },
    mergedConfig: function () { return live('mergedConfig', '/configs/backup'); },
    saveConfigSections: function (patch) {
      return live('saveConfigSections', { path: '/config/sections', method: 'PUT' }, patch);
    },
    service: function (action) {
      return live('service', { path: '/service/' + encodeURIComponent(action), method: 'POST' });
    },

    /* ---- mixin & config editor ---- */
    mixin: function () { return live('mixin', '/mixin'); },
    saveMixin: function (text) {
      return live('saveMixin', { path: '/mixin', method: 'PUT' }, { text: text });
    },
    validateConfig: function (payload) {
      return live('validateConfig', { path: '/config/validate', method: 'POST' }, payload || {});
    },
    profileRaw: function (id) {
      return live('profileRaw', { path: '/profiles/' + encodeURIComponent(id) + '/raw' });
    },
    saveProfileRaw: function (id, text) {
      return live('saveProfileRaw', { path: '/profiles/' + encodeURIComponent(id) + '/raw', method: 'PUT' }, { text: text });
    },

    /* ---- rule providers & geo data ---- */
    ruleProviders: function () { return live('ruleProviders', '/providers/rules'); },
    proxyProviders: function () { return live('providers', '/providers/proxies'); },
    updateProxyProvider: function (name) {
      return live('updateProxyProvider', { path: '/providers/proxies/' + encodeURIComponent(name) + '/update', method: 'POST' }, {});
    },
    updateRuleProvider: function (name) {
      return live('updateRuleProvider', { path: '/providers/rules/' + encodeURIComponent(name) + '/update', method: 'POST' }, {});
    },
    geoUpdate: function () { return live('geoUpdate', { path: '/system/geo', method: 'POST' }, {}); },

    /* ---- advanced DNS ---- */
    dnsConfig: function () { return live('dnsConfig', '/dns/config'); },
    /* Native (full DnsOptions) editor — bypasses the mihomo projection. */
    dnsRaw: function () { return live('dnsRaw', '/dns/raw'); },
    saveDnsRaw: function (dns) {
      return live('saveDnsRaw', { path: '/dns/raw', method: 'PUT' }, dns);
    },

    /* ---- LAN ACL ---- */
    acl: function () { return live('acl', '/proxy/acl'); },
    saveAcl: function (payload) {
      return live('saveAcl', { path: '/proxy/acl', method: 'PUT' }, payload);
    },

    /* ---- backup & restore ---- */
    backupList: function () { return live('backupList', '/backup'); },
    backupCreate: function (label) {
      return live('backupCreate', { path: '/backup', method: 'POST' }, { label: label || 'manual' });
    },
    backupRestore: function (name) {
      return live('backupRestore', { path: '/backup/restore', method: 'POST' }, { name: name });
    },
    backupDelete: function (name) {
      return live('backupDelete', { path: '/backup/' + encodeURIComponent(name), method: 'DELETE' });
    },
    /* Raw gzip body — bypasses the JSON wrapper on purpose. */
    backupUpload: async function (bytes, retried) {
      if (cfg.mock && mock && typeof mock.backupUpload === 'function') return mock.backupUpload(bytes);
      const headers = { 'Content-Type': 'application/gzip', Accept: 'application/json' };
      if (cfg.secret) headers['X-ANOVEX-Secret'] = cfg.secret;
      let response;
      try {
        response = await fetch(url('/backup/upload'), {
          method: 'POST', body: bytes, headers: headers, credentials: 'same-origin'
        });
      } catch (error) {
        throw new Error('上传失败：' + (error && error.message ? error.message : String(error)));
      }
      if (response.status === 401) {
        if (!retried && await auth.ask('密钥错误，请重新输入。'))
          return window.ANOVEXAPI.backupUpload(bytes, true);
        const denied = new Error('密钥错误'); denied.status = 401; denied.auth = true; throw denied;
      }
      const payload = await response.json().catch(function () { return {}; });
      if (!response.ok) throw new Error(payload.error || '恢复失败');
      return payload;
    },
    // Authenticated blob download: REST auth accepts headers only, so the
    // secret never travels in a URL (no logs / history leakage).
    backupDownload: async function (name, retried) {
      const headers = { Accept: 'application/gzip' };
      if (cfg.secret) headers['X-ANOVEX-Secret'] = cfg.secret;
      let response;
      try {
        response = await fetch(url('/backup/download/' + encodeURIComponent(name)), {
          headers: headers, credentials: 'same-origin', cache: 'no-store'
        });
      } catch (error) {
        throw new Error('下载失败：' + (error && error.message ? error.message : String(error)));
      }
      if (response.status === 401) {
        if (!retried && await auth.ask('密钥错误，请重新输入。'))
          return window.ANOVEXAPI.backupDownload(name, true);
        const denied = new Error('密钥错误'); denied.status = 401; denied.auth = true; throw denied;
      }
      if (!response.ok) throw new Error('下载失败 (' + response.status + ')');
      return response.blob();
    }
  };
})();
