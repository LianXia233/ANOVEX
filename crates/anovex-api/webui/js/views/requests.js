/* View: 连接 — live connections table with filter, pause and per-row close. */
(function () {
  'use strict';

  const ui = window.ANOVEXUI;
  const icon = window.ANOVEXIcons.svg;

  function requests(ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page';
    let paused = false;
    let keyword = '';

    root.innerHTML =
      '<div class="page-toolbar">' +
        '<div class="search">' + icon('search', 16) + '<input class="input" type="search" placeholder="筛选主机、规则或节点" aria-label="筛选连接"></div>' +
        '<button class="btn" data-act="pause" type="button">' + icon('pause', 16) + '暂停</button>' +
        '<button class="btn" data-act="close-all" type="button">' + icon('trash', 16) + '清空</button>' +
      '</div>' +
      '<section class="card is-flush">' +
        '<div class="card-head"><span class="glyph" data-icon="requests"></span><span class="card-title">实时连接</span>' +
        '<span class="card-end"><span class="chip is-primary" data-role="count">0</span></span></div>' +
        '<div class="table-wrap" data-role="table"></div>' +
      '</section>';

    const tableWrap = ui.$('[data-role="table"]', root);
    const countChip = ui.$('[data-role="count"]', root);
    const pauseBtn = ui.$('[data-act="pause"]', root);

    function rows() {
      const list = (ctx.state.connections || []).filter(function (item) {
        if (!keyword) return true;
        return ((item.host || '') + ' ' + (item.dest || '') + ' ' + (item.rule || '') + ' ' + (item.chain || '')).toLowerCase().indexOf(keyword) !== -1;
      });
      return list.slice().sort(function (a, b) { return (b.down || 0) - (a.down || 0); });
    }

    function render() {
      const data = rows();
      countChip.textContent = data.length;
      if (!data.length) {
        tableWrap.innerHTML = ui.empty(paused ? '已暂停' : '暂无连接', 'requests');
        return;
      }
      tableWrap.innerHTML = '<div class="list">' + data.slice(0, 100).map(function (item) {
        const host = item.host || item.dest || '未知目标';
        const port = Number(item.port) > 0 ? '<span class="list-port">:' + ui.esc(item.port) + '</span>' : '';
        const dest = item.dest && item.dest !== host ? ' → ' + ui.esc(item.dest) : '';
        /* Source port is noise at 390 px; keeping only the address leaves room
         * for the duration, which used to be ellipsised away. */
        const src = String(item.source || '').replace(/:\d+$/, '');
        const rule = item.rule ? '<span class="chip chip-plain">' + ui.esc(item.rule) + '</span>' : '';
        const chain = item.chain ? '<span class="chip">' + ui.esc(item.chain) + '</span>' : '';
        return '<div class="list-row">' +
          '<div class="list-main">' +
            '<div class="list-title" title="' + ui.esc(host + (item.port ? ':' + item.port : '')) + '">' +
              ui.esc(host) + port + '</div>' +
            (rule || chain ? '<div class="list-meta">' + rule + chain + '</div>' : '') +
            '<div class="list-sub" title="' + ui.esc((item.source || '') + dest) + '">' + ui.esc(src) + dest +
              ' · ' + ui.duration(item.duration) + ' · ' + ui.esc(item.network || 'tcp') + '</div>' +
          '</div>' +
          '<div class="list-side">' +
            '<span class="list-stat"><b><span class="dir">↑</span>' + ui.bytes(item.up) + '</b></span>' +
            '<span class="list-stat"><b><span class="dir">↓</span>' + ui.bytes(item.down) + '</b></span>' +
          '</div>' +
          '<button class="icon-button" data-close="' + ui.esc(item.id) + '" type="button" aria-label="关闭连接">' + icon('close', 14) + '</button>' +
        '</div>';
      }).join('') + '</div>';

      ui.$$('[data-close]', tableWrap).forEach(function (button) {
        button.addEventListener('click', function () {
          api.closeConnection(button.getAttribute('data-close'))
            .then(function () { return ctx.reloadConnections(); })
            .catch(function (error) { ui.toast('关闭失败: ' + error.message, 'error'); });
        });
      });
    }

    ui.$('input', root).addEventListener('input', ui.debounce(function (event) {
      keyword = event.target.value.trim();
      render();
    }, 150));

    pauseBtn.addEventListener('click', function () {
      paused = !paused;
      pauseBtn.classList.toggle('is-primary', paused);
      pauseBtn.innerHTML = icon(paused ? 'play' : 'pause', 16) + (paused ? '继续' : '暂停');
      if (!paused) render();
    });

    ui.$('[data-act="close-all"]', root).addEventListener('click', function () {
      const trigger = this;
      const list = (ctx.state.connections || []).slice();
      if (!list.length) { ui.toast('当前没有连接'); return; }
      ui.confirmSheet('关闭所有连接', '确定关闭当前 ' + list.length + ' 条连接吗?', function () {
        const button = ui.$('[data-act="close-all"]', root);
        button.disabled = true;
        Promise.all(list.map(function (item) {
          return api.closeConnection(item.id).catch(function () { return null; });
        })).then(function () {
          ctx.state.connections = [];
          render();
          ui.toast('已关闭 ' + list.length + ' 条连接', 'ok');
        }).catch(function (error) {
          ui.toast('关闭失败: ' + error.message, 'error');
        }).then(function () { button.disabled = false; });
      }, false, trigger);
    });

    render();
    ctx.onConnections = function () { if (!paused) render(); };
    /* Pushed every ~1.5s; pause freezes the table without dropping the
     * subscription, so resuming is instant. */
    const off = ctx.watch('connections', function () {
      if (paused) return;
      render();
    });
    if (ctx.onTeardown) ctx.onTeardown(off);
    return root;
  }

  window.ANOVEXViews = window.ANOVEXViews || {};
  window.ANOVEXViews.requests = requests;
})();
