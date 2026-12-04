/* View: DNS 引擎 — native-core DNS engine observability, aligned with the
 * AtomDNS WebUI feature set (查询日志 / 上游统计 / 域名排名) but served from
 * ANOVEX's own backend over GET /dns/upstreams + GET /dns/queries. The core
 * records every resolved query (cache hits included), so the page renders real
 * engine data: per-upstream latency/success, cache hit ratio, hottest domains
 * and a flush control. Manual resolution goes through /dns/resolve. */
(function () {
  'use strict';

  const ui = window.ANOVEXUI;
  const icon = window.ANOVEXIcons.svg;

  function ratioChip(value) {
    const pct = Math.round((Number(value) || 0) * 1000) / 10;
    const cls = pct >= 50 ? 'is-ok' : pct > 0 ? 'chip-plain' : 'is-warn';
    return '<span class="chip ' + cls + '">' + pct.toFixed(1).replace(/\.0$/, '') + '%</span>';
  }

  function statCard(data) {
    const upstreams = data.upstreams || [];
    const rows = upstreams.map(function (up) {
      const ok = (Number(up.successRatio) || 0) >= 0.99;
      return '<tr>' +
        '<td class="dns-domain" title="' + ui.esc(up.tag) + '">' + ui.esc(up.tag) + '</td>' +
        '<td class="num">' + ui.count(up.queries || 0) + '</td>' +
        '<td class="num' + ((up.failures || 0) ? ' is-bad' : ' muted') + '">' + ui.count(up.failures || 0) + '</td>' +
        '<td class="num">' + (up.avgLatencyMs || 0) + ' ms</td>' +
        '<td class="num muted">' + (up.maxLatencyMs || 0) + ' ms</td>' +
        '<td class="num"><span class="chip ' + (ok ? 'is-ok' : 'is-warn') + '">' +
          (Math.round((Number(up.successRatio) || 0) * 1000) / 10).toFixed(1).replace(/\.0$/, '') + '%</span></td>' +
        '</tr>';
    }).join('');
    return '<section class="card">' +
      '<div class="card-head"><span class="glyph" data-icon="dns"></span><span class="card-title">上游统计</span>' +
        '<span class="card-end"><span class="chip chip-plain">总查询 ' + ui.count(data.total || 0) + '</span>' +
        ratioChip(data.cacheHitRatio) + '<span class="muted">缓存命中</span></span></div>' +
      '<div class="table-wrap">' + (upstreams.length
        ? '<table class="data dns-stats"><thead><tr><th>上游</th><th class="num">查询</th><th class="num">失败</th><th class="num">平均延迟</th><th class="num">最大延迟</th><th class="num">成功率</th></tr></thead><tbody>' + rows + '</tbody></table>'
        : ui.empty('暂无上游数据 — 引擎收到查询后开始统计', 'dns')) + '</div>' +
    '</section>';
  }

  function rankCard(data) {
    const top = data.topDomains || [];
    const max = top.length ? top[0].count : 0;
    const rows = top.map(function (item) {
      const share = max ? Math.round((item.count / max) * 100) : 0;
      return '<div class="dns-rank-row">' +
        '<span class="dns-domain" title="' + ui.esc(item.name) + '">' + ui.esc(item.name) + '</span>' +
        '<span class="dns-rank-bar"><i style="width:' + share + '%"></i></span>' +
        '<span class="num muted">' + ui.count(item.count || 0) + '</span>' +
      '</div>';
    }).join('');
    return '<section class="card">' +
      '<div class="card-head"><span class="glyph" data-icon="split"></span><span class="card-title">热门域名排名</span>' +
        '<span class="card-end muted">审计窗口内 Top ' + top.length + '</span></div>' +
      '<div class="dns-rank">' + (rows || ui.empty('暂无查询 — 打开其它页面产生流量后回来看排名', 'dns')) + '</div>' +
    '</section>';
  }

  function dnsEngine(ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page';
    let keyword = '';

    root.innerHTML =
      '<div class="page-toolbar">' +
        '<div class="search">' + icon('search', 16) +
          '<input class="input" type="search" placeholder="过滤域名 / 上游" aria-label="过滤查询记录">' +
        '</div>' +
        '<button class="btn" data-act="flush" type="button">' + icon('refresh', 16) + '清空 DNS 缓存</button>' +
        '<button class="btn is-primary" data-act="refresh" type="button">' + icon('check', 16) + '刷新</button>' +
      '</div>' +
      '<div class="dns-status" data-role="status" role="status"></div>' +
      '<div class="dns-note">DNS 引擎实时观测：上游延迟与成功率、缓存命中、热门域名排名与查询日志。统计来自内核审计环（默认保留 4096 条），不记录客户端 IP。</div>' +
      '<div data-role="stats"></div>' +
      '<div data-role="rank"></div>' +
      '<section class="card is-flush"><div class="card-head"><span class="glyph" data-icon="dns"></span><span class="card-title">查询日志</span></div>' +
        '<div class="table-wrap" data-role="table"></div></section>';

    const search = ui.$('[type="search"]', root);
    const statusBar = ui.$('[data-role="status"]', root);
    const stats = ui.$('[data-role="stats"]', root);
    const rank = ui.$('[data-role="rank"]', root);
    const table = ui.$('[data-role="table"]', root);
    let queries = [];
    let engine = { running: false, listening: false, listen: '127.0.0.1', listenPort: 1053 };

    function renderStatus() {
      if (!engine.running) {
        statusBar.innerHTML = '<span class="chip is-warn">DNS 引擎未启用</span>' +
          '<span class="muted">配置 dns.servers 后引擎才会开始工作</span>';
        return;
      }
      if (!engine.listening) {
        statusBar.innerHTML = '<span class="chip is-warn">服务端未监听</span>' +
          '<span class="muted">内核只在被显式调用时解析；打开「DNS 进阶 → 局域网 DNS」接管，或设置 dns.listen_port，才能收内网查询</span>';
        return;
      }
      statusBar.innerHTML = '<span class="chip is-ok">监听 ' + ui.esc(engine.listen + ':' + engine.listenPort) + '</span>' +
        '<span class="muted">查询日志与上游统计实时刷新</span>';
    }

    function emptyHint(idle) {
      if (!engine.running) return ui.empty('DNS 引擎未启用 — 配置 dns.servers 后可用', 'dns');
      if (!engine.listening) {
        return ui.empty('DNS 服务端未监听 — 打开「DNS 进阶 → 局域网 DNS」接管，或设置 dns.auto_listen / listen_port', 'dns');
      }
      return ui.empty(idle, 'dns');
    }

    function renderTable() {
      const kw = keyword.toLowerCase();
      const list = queries.filter(function (row) {
        if (!kw) return true;
        const hay = ((row.domain || '') + ' ' + (row.origin || '') + ' ' + (row.result || '')).toLowerCase();
        return hay.indexOf(kw) !== -1;
      });
      if (!list.length) {
        table.innerHTML = emptyHint('暂无 DNS 查询记录 — 让内网 DNS 指向 ' + engine.listen + '#' + engine.listenPort + ' 后即可看到');
        return;
      }
      table.innerHTML = '<table class="data dns-log"><thead><tr>' +
          '<th class="c-dns-time c-opt">时间</th><th class="c-dns-domain">域名</th><th class="c-dns-type">类型</th>' +
          '<th class="c-dns-origin c-opt">上游</th><th class="c-dns-result">结果</th><th class="c-dns-elapsed num">耗时</th>' +
        '</tr></thead><tbody>' +
        list.map(function (row) {
          const cached = row.cached ? '<span class="chip">' + (row.stale ? '过期刷新' : '缓存') + '</span> ' : '';
          const failed = row.result === '查询失败' ? '<span class="chip is-warn">失败</span> ' : '';
          return '<tr>' +
            '<td class="c-dns-time c-opt muted">' + ui.esc(ui.clock(row.time)) + '</td>' +
            '<td class="c-dns-domain dns-domain" title="' + ui.esc(row.domain) + '">' + ui.esc(row.domain) + '</td>' +
            '<td class="c-dns-type"><span class="chip chip-plain">' + ui.esc(row.qtype || '—') + '</span></td>' +
            '<td class="c-dns-origin c-opt"><span class="chip chip-plain">' + ui.esc(row.origin || '—') + '</span></td>' +
            '<td class="c-dns-result dns-result">' + cached + failed + ui.esc(row.result || '—') + '</td>' +
            '<td class="c-dns-elapsed num">' + (row.elapsed || 0) + ' ms</td>' +
          '</tr>';
        }).join('') + '</tbody></table>';
    }

    /* Engine/listener state changes rarely: poll it at most every 10 s while the tables keep
     * refreshing at their own pace. */
    let metaAt = 0;
    function refreshMeta(force) {
      const now = Date.now();
      if (!force && now - metaAt < 10000) return Promise.resolve();
      metaAt = now;
      return api.dnsConfig().then(function (data) {
        const dns = (data && data.dns) || {};
        engine.running = !!(data && data.running);
        engine.listening = dns.listening === undefined
          ? dns.listen_port != null
          : dns.listening === true;
        engine.listen = dns.listen || '127.0.0.1';
        engine.listenPort = dns.listen_port || 1053;
        renderStatus();
      }).catch(function () { /* keep the previous state */ });
    }

    function refreshAll() {
      return Promise.all([api.dnsUpstreams(), api.dnsQueries()])
        .then(function (results) {
          stats.innerHTML = statCard(results[0] || {});
          rank.innerHTML = rankCard(results[0] || {});
          // Cards are re-rendered after the page mounted, so their Material Symbols glyphs
          // never went through the one-shot icon mount and showed up as empty squares.
          window.ANOVEXIcons.mount(stats);
          window.ANOVEXIcons.mount(rank);
          const list = Array.isArray(results[1]) ? results[1] : [];
          queries = list.slice().reverse();
          renderTable();
          return refreshMeta(false);
        })
        .catch(function (error) {
          if (error && error.status === 401) {
            ui.toast('会话已失效，请重新输入密钥', 'error');
            return;
          }
          if (error && error.status === 501) {
            engine.running = false;
            renderStatus();
            stats.innerHTML = '<section class="card"><div class="card-head"><span class="glyph" data-icon="dns"></span>' +
              '<span class="card-title">DNS 引擎</span></div>' + ui.empty('DNS 引擎未启用（配置 dns.servers 后可用）', 'dns') + '</section>';
            rank.innerHTML = '';
            renderTable();
            return;
          }
          /* offline: keep last data on screen */
        });
    }

    search.addEventListener('input', ui.debounce(function () {
      keyword = search.value.trim();
      renderTable();
    }, 150));

    ui.$('[data-act="flush"]', root).addEventListener('click', function () {
      const button = this;
      button.disabled = true;
      api.flushDns()
        .then(function (data) {
          ui.toast('已清空 ' + ((data && data.purged) || 0) + ' 条 DNS 缓存', 'ok');
          return refreshAll();
        })
        .catch(function (error) { ui.toast('清空失败: ' + (error.message || error), 'error'); })
        .then(function () { button.disabled = false; });
    });
    ui.$('[data-act="refresh"]', root).addEventListener('click', function () {
      const button = this;
      button.disabled = true;
      refreshAll().then(function () { button.disabled = false; });
    });

    renderStatus();
    renderTable();
    refreshAll();
    refreshMeta(true);
    const timer = window.setInterval(function () {
      if (document.hidden) return;
      refreshAll();
    }, 3000);
    if (ctx.onTeardown) ctx.onTeardown(function () { window.clearInterval(timer); });
    return root;
  }

  window.ANOVEXViews = window.ANOVEXViews || {};
  window.ANOVEXViews.dnsEngine = dnsEngine;
})();
