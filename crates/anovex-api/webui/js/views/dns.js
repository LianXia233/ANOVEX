/* View: DNS 查询 — live query log of the native DNS engine.
 *
 * Data source: GET /dns/queries, the engine's own bounded audit ring (every resolve, cache
 * hit and failure, newest last). GET /dns/config tells us whether the engine is running AND
 * whether the server is actually listening — an empty log has two very different causes and
 * the page has to say which one applies instead of a generic "no records".
 */
(function () {
  'use strict';

  const ui = window.ANOVEXUI;
  const icon = window.ANOVEXIcons.svg;

  /* Type filters plus one chip per upstream tag, filled in from the live log. */
  const BASE_TABS = ['全部', 'A', 'AAAA', '缓存'];

  function dnsQuery(ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page dns-queries';
    let tab = '全部';
    let keyword = '';
    let rows = [];
    let tabs = BASE_TABS.slice();
    let engine = { running: false, listening: false, listen: '127.0.0.1', listenPort: 1053, total: 0, hitRatio: 0 };

    root.innerHTML =
      '<div class="page-toolbar">' +
        '<div class="search">' + icon('search', 16) +
          '<input class="input" type="search" placeholder="过滤域名 / IP / 上游" aria-label="过滤 DNS 查询">' +
        '</div>' +
        '<input class="input dns-resolve-input" data-role="resolve-name" type="text" placeholder="手动查询域名">' +
        '<select class="select dns-type-select" data-role="resolve-type" aria-label="记录类型">' +
          '<option value="A">A</option><option value="AAAA">AAAA</option>' +
          '<option value="CNAME">CNAME</option><option value="MX">MX</option>' +
          '<option value="TXT">TXT</option><option value="NS">NS</option><option value="PTR">PTR</option>' +
        '</select>' +
        '<button class="btn is-primary" data-act="resolve" type="button">' + icon('bolt', 16) + '查询</button>' +
      '</div>' +
      '<div class="dns-status" data-role="status" role="status"></div>' +
      '<div class="dns-note">「发起」是该查询命中的上游 tag，「来源」是上游地址；内核审计环保留最近的查询与缓存命中，不记录客户端 IP。</div>' +
      '<div class="seg-chips" data-role="tabs" role="tablist" aria-label="过滤"></div>' +
      '<section class="card is-flush"><div class="table-wrap" data-role="table"></div></section>';

    const search = ui.$('[type="search"]', root);
    const tabsBar = ui.$('[data-role="tabs"]', root);
    const table = ui.$('[data-role="table"]', root);
    const statusBar = ui.$('[data-role="status"]', root);

    function statusChip() {
      if (!engine.running) {
        return '<span class="chip is-warn">DNS 引擎未启用</span>' +
          '<span class="muted">配置中缺少 dns.servers，WebUI 无法看到查询</span>';
      }
      if (!engine.listening) {
        return '<span class="chip is-warn">服务端未监听</span>' +
          '<span class="muted">内核只能被动解析，内网查询不会经过它 — 在配置中设置 dns.listen_port（推荐 1053）或打开 dns.auto_listen</span>';
      }
      return '<span class="chip is-ok">监听 ' + ui.esc(engine.listen + ':' + engine.listenPort) + '</span>' +
        '<span class="muted">累计 ' + ui.count(engine.total) + ' 条 · 缓存命中 ' +
        (Math.round((Number(engine.hitRatio) || 0) * 1000) / 10).toFixed(1).replace(/\.0$/, '') + '%</span>';
    }

    function renderStatus() {
      statusBar.innerHTML = statusChip();
    }

    function rowsOf() {
      return rows.filter(function (row) {
        if (tab === 'A' || tab === 'AAAA') {
          if ((row.qtype || '') !== tab) return false;
        } else if (tab === '缓存') {
          if (!row.cached) return false;
        } else if (tab !== '全部') {
          if ((row.origin || '') !== tab) return false;
        }
        if (!keyword) return true;
        const hay = ((row.domain || '') + ' ' + (row.result || '') + ' ' + (row.source || '') + ' ' + (row.origin || '')).toLowerCase();
        return hay.indexOf(keyword.toLowerCase()) !== -1;
      });
    }

    /* Upstream tags are only known once the log has rows, so the chip row is derived from the
     * data instead of a hardcoded (and always empty) 代理/直连 pair. */
    function syncTabs() {
      const seen = [];
      rows.forEach(function (row) {
        const tag = row.origin || '';
        if (tag && seen.indexOf(tag) === -1) seen.push(tag);
      });
      const next = BASE_TABS.concat(seen.slice(0, 4));
      if (tab !== '全部' && next.indexOf(tab) === -1) tab = '全部';
      if (next.join('|') === tabs.join('|')) return;
      tabs = next;
      renderTabs();
    }

    function renderTabs() {
      tabsBar.innerHTML = tabs.map(function (label) {
        return '<button class="seg-chip' + (tab === label ? ' is-active' : '') +
          '" data-tab="' + ui.esc(label) + '" type="button" role="tab" aria-selected="' + (tab === label) + '">' +
          ui.esc(label) + '</button>';
      }).join('');
      ui.$$('[data-tab]', tabsBar).forEach(function (button) {
        button.addEventListener('click', function () {
          tab = button.getAttribute('data-tab');
          renderTabs();
          renderRows();
        });
      });
    }

    function emptyState() {
      if (!engine.running) return ui.empty('DNS 引擎未启用 — 配置 dns.servers 后可用', 'dns');
      if (!engine.listening) return ui.empty('DNS 服务端未监听 — 打开「DNS 进阶 → 局域网 DNS」接管，或设置 dns.auto_listen / listen_port', 'dns');
      return ui.empty('暂无 DNS 查询记录 — 到「DNS 进阶 → 局域网 DNS」打开接管，或让内网 DNS 指向 ' + engine.listen + '#' + engine.listenPort, 'dns');
    }

    function renderRows() {
      const list = rowsOf();
      if (!list.length) {
        table.innerHTML = emptyState();
        return;
      }
      table.innerHTML = '<table class="data dns-log"><thead><tr>' +
          '<th class="c-dns-time c-opt">时间</th><th class="c-dns-domain">域名</th><th class="c-dns-type">类型</th><th class="c-dns-origin c-opt">发起</th><th class="c-dns-result">结果</th><th class="c-dns-source c-opt">来源</th><th class="c-dns-elapsed num">耗时</th>' +
        '</tr></thead><tbody>' +
        list.map(function (row) {
          const flags = (row.cached ? '<span class="chip">' + (row.stale ? '过期刷新' : '缓存') + '</span> ' : '') +
            (row.result === '查询失败' ? '<span class="chip is-warn">失败</span> ' : '');
          const result = row.result ? ui.esc(row.result) : '—';
          return '<tr>' +
            '<td class="c-dns-time c-opt muted">' + ui.esc(ui.clock(row.time)) + '</td>' +
            '<td class="c-dns-domain dns-domain" title="' + ui.esc(row.domain) + '">' + ui.esc(row.domain) + '</td>' +
            '<td class="c-dns-type"><span class="chip chip-plain">' + ui.esc(row.qtype || '—') + '</span></td>' +
            '<td class="c-dns-origin c-opt"><span class="chip chip-plain">' + ui.esc(row.origin || '其他') + '</span></td>' +
            '<td class="c-dns-result dns-result">' + flags + result + '</td>' +
            '<td class="c-dns-source c-opt muted dns-source" title="' + ui.esc(row.source || '') + '">' + ui.esc(row.source || '—') + '</td>' +
            '<td class="c-dns-elapsed num">' + (row.elapsed || 0) + ' ms</td>' +
          '</tr>';
        }).join('') + '</tbody></table>';
    }

    /* In-flight guard: the 2 s timer and a 12 s request timeout meant up to
     * six concurrent requests were in flight at once on a slow router. */
    let inflight = false;

    function refresh() {
      if (inflight) return Promise.resolve();
      inflight = true;
      return api.dnsQueries().then(function (data) {
        const list = Array.isArray(data) ? data : [];
        /* The endpoint returns oldest→newest; the page reads best newest→oldest. */
        rows = list.slice().reverse();
        syncTabs();
        renderRows();
      }).catch(function (error) {
        /* A 401 must not become an unhandled rejection from the timer:
         * the API layer already asks for the secret. */
        if (error && error.status === 401) {
          ui.toast('会话已失效，请重新输入密钥', 'error');
          return;
        }
        if (error && error.status === 501) {
          engine.running = false;
          renderStatus();
          renderRows();
        }
        /* offline: keep the last rows on screen */
      }).then(function () {
        inflight = false;
      }, function () {
        inflight = false;
      });
    }

    /* Engine state changes rarely, so it is polled at most every 10 s instead of on every
     * 2 s log tick; the counters ride along on the same request. */
    let metaAt = 0;
    function refreshMeta(force) {
      const now = Date.now();
      if (!force && now - metaAt < 10000) return Promise.resolve();
      metaAt = now;
      return Promise.all([
        api.dnsConfig().catch(function () { return null; }),
        api.dnsUpstreams().catch(function () { return null; })
      ]).then(function (results) {
        const data = results[0];
        const stats = results[1];
        if (data) {
          const dns = data.dns || {};
          engine.running = !!data.running;
          // Backends before the listening flag reported only the port.
          engine.listening = dns.listening === undefined
            ? dns.listen_port != null
            : dns.listening === true;
          engine.listen = dns.listen || '127.0.0.1';
          engine.listenPort = dns.listen_port || 1053;
        }
        if (stats) {
          engine.total = stats.total || 0;
          engine.hitRatio = stats.cacheHitRatio || 0;
        }
        renderStatus();
        renderRows();
      });
    }

    function refreshStats() { return refreshMeta(true); }

    search.addEventListener('input', ui.debounce(function () {
      keyword = search.value.trim();
      renderRows();
    }, 150));

    ui.$('[data-act="resolve"]', root).addEventListener('click', function () {
      const button = this;
      const input = ui.$('[data-role="resolve-name"]', root);
      const typeSel = ui.$('[data-role="resolve-type"]', root);
      const name = (input.value || '').trim();
      if (!name) { ui.toast('请输入要查询的域名', 'error'); return; }
      button.disabled = true;
      api.dnsResolve(name, typeSel.value)
        .then(function (reply) {
          const answers = ((reply && (reply.answer || reply.Answer)) || [])
            .map(function (record) { return record.data; });
          ui.toast(name + ' → ' + (answers.length ? answers.join(', ') : '无记录'), answers.length ? 'ok' : 'error');
          return Promise.all([refresh(), refreshStats()]);
        })
        .catch(function (error) { ui.toast('查询失败: ' + (error.message || error), 'error'); })
        .then(function () { button.disabled = false; });
    });

    renderTabs();
    renderStatus();
    renderRows();
    refreshMeta(true).then(function () { return Promise.all([refresh(), refreshStats()]); });
    const timer = window.setInterval(function () {
      if (document.hidden) return;
      refresh();
      refreshMeta(false);
    }, 2000);
    if (ctx.onTeardown) ctx.onTeardown(function () { window.clearInterval(timer); });
    return root;
  }

  window.ANOVEXViews = window.ANOVEXViews || {};
  window.ANOVEXViews.dns = dnsQuery;
})();
