/* ANOVEX WebUI — shared UI primitives: dom helpers, toasts, sheets,
 * switches, charts, counters, press ripple. View files stay lean by
 * consuming these. */
window.ANOVEXUI = (function () {
  'use strict';

  function $(selector, root) {
    return (root || document).querySelector(selector);
  }

  function $$(selector, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(selector));
  }

  function esc(text) {
    return String(text == null ? '' : text)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  /* ------------------------------------------------------------ formatting */

  function bytes(value) {
    const v = Number(value) || 0;
    if (v < 1024) return Math.round(v) + ' B';
    const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
    let n = v, i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
    return (n >= 100 ? n.toFixed(0) : n.toFixed(1)) + ' ' + units[i];
  }

  function splitBytes(value) {
    const v = Number(value) || 0;
    if (v < 1024) return { value: String(Math.round(v)), unit: 'B' };
    const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
    let n = v, i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
    return { value: n >= 100 ? n.toFixed(0) : n.toFixed(1), unit: units[i] };
  }

  function rate(value) {
    const split = splitBytes(value);
    return split.value + ' ' + split.unit + '/s';
  }

  function count(value) {
    const v = Number(value) || 0;
    if (v >= 10000) return (v / 10000).toFixed(1).replace(/\.0$/, '') + 'w';
    if (v >= 1000) return (v / 1000).toFixed(1).replace(/\.0$/, '') + 'k';
    return String(v);
  }

  function duration(seconds) {
    const s = Math.max(0, Math.floor(Number(seconds) || 0));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
    const pad = function (x) { return String(x).padStart(2, '0'); };
    if (h > 24) {
      const days = Math.floor(h / 24);
      return days + ' 天 ' + pad(h % 24) + ':' + pad(m) + ':' + pad(sec);
    }
    return pad(h) + ':' + pad(m) + ':' + pad(sec);
  }

  function clock(ts) {
    const d = new Date((Number(ts) || 0) * 1000);
    const pad = function (x) { return String(x).padStart(2, '0'); };
    return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  }

  function delayTone(delay) {
    const v = Number(delay) || 0;
    if (!v) return 'bad';
    if (v < 200) return 'ok';
    if (v < 500) return 'warn';
    return 'bad';
  }

  /* --------------------------------------------------------------- polling */

  const timers = {};

  function every(key, fn, interval) {
    stop(key);
    timers[key] = window.setInterval(fn, interval || 2000);
    fn();
  }

  function stop(key) {
    if (timers[key]) { window.clearInterval(timers[key]); delete timers[key]; }
  }

  function stopAll() {
    Object.keys(timers).forEach(stop);
  }

  function debounce(fn, ms) {
    let timer = null;
    return function () {
      const args = arguments, self = this;
      window.clearTimeout(timer);
      timer = window.setTimeout(function () { fn.apply(self, args); }, ms || 150);
    };
  }

  /* ----------------------------------------------------------------- toast */

  /* Toasts are deduplicated by text and capped: a chatty status stream used
   * to stack dozens of nodes on top of the header. Repeats just restart the
   * lifetime of the existing bubble; a fourth message evicts the oldest. */
  const toastItems = [];

  function dropToast(item) {
    if (item.removed) return;
    item.removed = true;
    const index = toastItems.indexOf(item);
    if (index >= 0) toastItems.splice(index, 1);
    window.clearTimeout(item.timer);
    window.clearTimeout(item.fadeTimer);
    item.node.classList.remove('is-in');
    item.fadeTimer = window.setTimeout(function () { item.node.remove(); }, 240);
  }

  function toast(message, kind) {
    const stack = document.getElementById('toast-stack');
    if (!stack) return;
    const cls = kind === 'error' ? 'is-error' : kind === 'ok' ? 'is-ok' : '';
    const key = cls + '|' + message;
    let item = null;
    for (let i = 0; i < toastItems.length; i++) {
      if (toastItems[i].key === key) { item = toastItems[i]; break; }
    }
    if (item) {
      window.clearTimeout(item.timer);
      window.clearTimeout(item.fadeTimer);
      item.node.classList.add('is-in');
      item.timer = window.setTimeout(function () { dropToast(item); }, 3200);
      return;
    }
    const node = document.createElement('div');
    node.className = 'toast ' + cls;
    node.innerHTML = '<span class="toast-dot"></span><span>' + esc(message) + '</span>';
    stack.appendChild(node);
    item = { key: key, node: node, timer: null, fadeTimer: null, removed: false };
    toastItems.push(item);
    window.requestAnimationFrame(function () { node.classList.add('is-in'); });
    item.timer = window.setTimeout(function () { dropToast(item); }, 3200);
    while (toastItems.length > 3) dropToast(toastItems[0]);
  }

  /* ----------------------------------------------------------------- sheet */

  /* Responsive config dialog: right drawer on desktop, bottom sheet on
   * mobile. Dismissal rules are strict on purpose:
   *   - clicking the backdrop NEVER closes (no accidental config loss)
   *   - closing goes only through the explicit close button (or Esc)
   *   - with unsaved edits the close request is intercepted and an inline
   *     bar offers 继续编辑 / 放弃更改 */

  let sheetDirty = false;
  let sheetBusy = false;

  function isMobileViewport() { return window.innerWidth < 860; }

  function openSheet(title, html, bind, opts) {
    const options = opts || {};
    const backdrop = document.getElementById('sheet-backdrop');
    const sheet = document.getElementById('sheet');
    if (!sheet) return;
    sheetDirty = false;
    sheetBusy = typeof options.busy === 'function' ? options.busy : null;

    document.getElementById('sheet-title').textContent = title;
    const body = document.getElementById('sheet-body');
    body.innerHTML = html;
    window.ANOVEXIcons.mount(body);

    document.documentElement.classList.toggle('is-mobile-sheet', isMobileViewport());
    backdrop.hidden = false;
    sheet.setAttribute('aria-hidden', 'false');
    window.requestAnimationFrame(function () {
      backdrop.classList.add('is-in');
      sheet.classList.add('is-in');
    });

    document.getElementById('sheet-close').onclick = function () { requestSheetClose(); };
    /* Deliberately NOT closing on backdrop/outside click. */
    backdrop.onclick = null;

    /* The dirty-markers must be installed once: #sheet-body is a permanent
     * node, so re-adding them per openSheet accumulated listeners forever. */
    if (!body.dataset.dirtyWired) {
      body.dataset.dirtyWired = '1';
      body.addEventListener('input', function () { sheetDirty = true; }, true);
      body.addEventListener('change', function () { sheetDirty = true; }, true);
    }
    removeUnsavedBar(body);

    if (typeof bind === 'function') bind(body, requestSheetClose, {
      markSaved: function () { sheetDirty = false; removeUnsavedBar(body); }
    });
  }

  function removeUnsavedBar(body) {
    const bar = $('.unsaved-bar', body);
    if (bar) bar.remove();
  }

  function requestSheetClose() {
    const body = document.getElementById('sheet-body');
    if (sheetBusy && sheetBusy()) return; /* async work in flight */
    if (sheetDirty) { showUnsavedBar(body); return; }
    closeSheet();
  }

  function showUnsavedBar(body) {
    let bar = $('.unsaved-bar', body);
    if (bar) { bar.classList.remove('is-shown'); void bar.offsetWidth; bar.classList.add('is-shown'); return; }
    bar = document.createElement('div');
    bar.className = 'unsaved-bar is-shown';
    bar.innerHTML = '<span>有未保存的更改</span>' +
      '<button class="btn" data-keep type="button">继续编辑</button>' +
      '<button class="btn is-danger" data-discard type="button">放弃更改</button>';
    body.insertBefore(bar, body.firstChild);
    $('[data-keep]', bar).addEventListener('click', function () {
      sheetDirty = false;
      bar.remove();
    });
    $('[data-discard]', bar).addEventListener('click', function () {
      sheetDirty = false;
      closeSheet();
    });
  }

  function closeSheet() {
    const backdrop = document.getElementById('sheet-backdrop');
    const sheet = document.getElementById('sheet');
    if (!sheet || sheet.getAttribute('aria-hidden') === 'true') return;
    backdrop.classList.remove('is-in');
    sheet.classList.remove('is-in');
    sheet.setAttribute('aria-hidden', 'true');
    sheetDirty = false;
    window.setTimeout(function () { backdrop.hidden = true; }, 260);
  }

  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape') return;
    const sheet = document.getElementById('sheet');
    if (sheet && sheet.getAttribute('aria-hidden') === 'false') requestSheetClose();
  });

  /* ------------------------------------------------------------- popover */

  let activePopover = null;

  /* Anchored bubble for one-shot questions. No backdrop and no aria-modal:
   * the page is never squeezed into a drawer or dimmed. Dismissal is Esc or
   * an outside click; the form itself supplies explicit buttons. */
  function showPopover(anchor, html, bind, opts) {
    const options = opts || {};
    if (activePopover) activePopover.close();

    const pop = document.createElement('div');
    pop.className = 'ui-popover' + (options.placement === 'top' ? ' is-top' : '');
    pop.setAttribute('role', 'dialog');
    pop.innerHTML = '<div class="ui-popover-card">' + html + '</div>';
    const card = pop.firstElementChild;
    let disposed = false;

    function place() {
      if (options.placement === 'top') return;
      pop.style.left = '';
      pop.style.top = '';
      pop.classList.remove('is-centered');
      const rect = anchor && anchor.getBoundingClientRect ? anchor.getBoundingClientRect() : null;
      const w = pop.offsetWidth, h = pop.offsetHeight, m = 10;
      if (!rect || !rect.width || window.innerWidth < 560 || rect.top < h + m * 2) {
        pop.classList.add('is-centered');
        return;
      }
      const left = Math.max(m, Math.min(rect.left + rect.width / 2 - w / 2, window.innerWidth - w - m));
      let top = rect.top - h - m;
      if (top < m) top = Math.min(rect.bottom + m, window.innerHeight - h - m);
      pop.style.left = left + 'px';
      pop.style.top = Math.max(m, top) + 'px';
    }

    function close() {
      if (disposed) return;
      disposed = true;
      document.removeEventListener('pointerdown', onOutside, true);
      document.removeEventListener('keydown', onKey, true);
      if (activePopover && activePopover.close === close) activePopover = null;
      pop.classList.remove('is-in');
      window.setTimeout(function () { pop.remove(); }, 180);
      if (typeof options.onDismiss === 'function') options.onDismiss();
    }
    function onOutside(event) {
      if (!disposed && options.outsideClose !== false && !pop.contains(event.target)) close();
    }
    function onKey(event) {
      if (event.key === 'Escape') { event.stopPropagation(); close(); }
    }

    activePopover = { close: close };
    document.addEventListener('pointerdown', onOutside, true);
    document.addEventListener('keydown', onKey, true);
    document.body.appendChild(pop);
    if (typeof bind === 'function') bind(card, close);
    window.requestAnimationFrame(function () { pop.classList.add('is-in'); place(); });
    return { close: close, node: pop };
  }

  function confirmSheet(title, text, onConfirm, danger, anchor) {
    const trigger = anchor || (document.activeElement && document.activeElement !== document.body
      ? document.activeElement : null);
    showPopover(trigger,
      '<div class="popover-title">' + esc(title) + '</div>' +
      '<div class="popover-note">' + esc(text) + '</div>' +
      '<div class="popover-actions">' +
        '<button class="btn btn-sm" data-cancel type="button">取消</button>' +
        '<button class="btn btn-sm ' + (danger === false ? 'is-primary' : 'is-danger') + '" data-confirm type="button">确定</button>' +
      '</div>',
      function (card, close) {
        $('[data-cancel]', card).addEventListener('click', close);
        $('[data-confirm]', card).addEventListener('click', function () {
          close();
          onConfirm();
        });
      });
  }

  /* --------------------------------------------------------------- widgets */

  function switchHtml(key, on, label) {
    return '<button class="switch' + (on ? ' is-on' : '') + '" role="switch" aria-checked="' +
      (!!on) + '" aria-label="' + esc(label || key) + '" data-switch="' + esc(key) + '" type="button">' +
      '<span class="thumb"></span></button>';
  }

  /* One switch state, one source of truth: visual class and ARIA must never
   * drift apart (an optimistic toggle used to leave aria-checked stale). */
  function setSwitch(el, on) {
    if (!el) return;
    const value = !!on;
    el.classList.toggle('is-on', value);
    el.setAttribute('aria-checked', String(value));
  }

  function isSwitchOn(el) { return !!(el && el.classList.contains('is-on')); }

  function head(title, opts) {
    const options = opts || {};
    return '<div class="card-head"><span class="glyph" data-icon="' + options.glyph + '"></span>' +
      '<span class="card-title">' + esc(title) + '</span>' +
      (options.end ? '<span class="card-end">' + options.end + '</span>' : '') +
      (options.chevron ? '<span class="chevron" data-icon="chevron"></span>' : '') +
      '</div>';
  }

  function empty(text, glyph) {
    const iconHtml = (window.ANOVEXIcons && typeof window.ANOVEXIcons.svg === 'function')
      ? window.ANOVEXIcons.svg(glyph || 'info', 28)
      : '';
    return '<div class="empty">' +
      '<div class="empty-stage">' +
        '<svg class="empty-radar" viewBox="0 0 80 80" width="76" height="76" aria-hidden="true">' +
          '<circle class="radar-ring r1" cx="40" cy="40" r="22" fill="none" stroke="currentColor" stroke-width="1.2"/>' +
          '<circle class="radar-ring r2" cx="40" cy="40" r="34" fill="none" stroke="currentColor" stroke-width="1" stroke-dasharray="3 5"/>' +
        '</svg>' +
        '<span class="empty-icon">' + iconHtml + '</span>' +
      '</div>' +
      '<span>' + esc(text) + '</span></div>';
  }

  function skeletonRows(count) {
    let rows = '';
    for (let i = 0; i < (count || 3); i++) {
      rows += '<div class="sk-row" style="animation-delay:' + (i * 0.12) + 's"></div>';
    }
    return '<div class="skeleton">' + rows + '</div>';
  }

  /* Press feedback: a Material-style ripple + pressed scale. */
  function pressable(node, handler) {
    node.classList.add('pressable');
    node.addEventListener('pointerdown', function (event) {
      const rect = node.getBoundingClientRect();
      const ripple = document.createElement('span');
      ripple.className = 'ripple';
      const size = Math.max(rect.width, rect.height);
      ripple.style.width = ripple.style.height = size + 'px';
      ripple.style.left = (event.clientX - rect.left - size / 2) + 'px';
      ripple.style.top = (event.clientY - rect.top - size / 2) + 'px';
      node.appendChild(ripple);
      window.setTimeout(function () { ripple.remove(); }, 520);
    });
    node.addEventListener('click', function (event) { handler(event); });
  }

  function countUp(node, target, format) {
    const from = Number(node.dataset.value || 0);
    const to = Number(target) || 0;
    if (Math.abs(to - from) < 0.01) {
      node.textContent = format ? format(to) : String(to);
      node.dataset.value = String(to);
      return;
    }
    const start = performance.now();
    const step = function (now) {
      const t = Math.min(1, (now - start) / 360);
      const eased = 1 - Math.pow(1 - t, 3);
      const value = from + (to - from) * eased;
      node.textContent = format ? format(value) : String(Math.round(value));
      if (t < 1) window.requestAnimationFrame(step);
      else node.dataset.value = String(to);
    };
    window.requestAnimationFrame(step);
  }

  /* Smooth sparkline with area fill; animates on each redraw. */
  function renderChart(node, values, opts) {
    const options = opts || {};
    const height = options.height || Math.max(88, node.clientHeight || 96);
    const width = node.clientWidth || 300;
    const data = (values || []).slice(-60);
    if (!data.length) { node.innerHTML = ''; return; }
    const max = Math.max.apply(null, data.concat([options.minScale || 1024])) * 1.12;
    const stepX = data.length > 1 ? width / (data.length - 1) : width;
    const points = data.map(function (v, i) {
      const x = i * stepX;
      // Gentle sqrt compression keeps small fluctuations visible even after a large spike.
      const ratio = Math.sqrt(Math.max(0, v) / max);
      const y = height - ratio * (height - 12) - 4;
      return [x.toFixed(1), y.toFixed(1)];
    });
    let path = 'M' + points[0][0] + ' ' + points[0][1];
    for (let i = 1; i < points.length; i++) {
      const prev = points[i - 1], cur = points[i];
      const mx = ((Number(prev[0]) + Number(cur[0])) / 2).toFixed(1);
      path += ' C' + mx + ' ' + prev[1] + ' ' + mx + ' ' + cur[1] + ' ' + cur[0] + ' ' + cur[1];
    }
    const area = path + ' L' + width + ' ' + height + ' L0 ' + height + ' Z';
    const tone = options.tone || (node.classList.contains('is-up') ? 'up' : node.classList.contains('is-down') ? 'down' : 'up');
    /* The definition and the fill must reference the same id: two separate
     * random calls left the area unfilled. */
    const lastPt = points[points.length - 1];
    const gradientId = 'grad-' + tone + '-' + Math.round(Math.random() * 1e6);
    const gridY1 = (height * 0.35).toFixed(1);
    const gridY2 = (height * 0.68).toFixed(1);
    node.innerHTML =
      '<svg viewBox="0 0 ' + width + ' ' + height + '" preserveAspectRatio="none" class="chart-svg">' +
      '<defs><linearGradient id="' + gradientId + '" x1="0" y1="0" x2="0" y2="1">' +
      '<stop offset="0" stop-color="var(--chart-' + tone + ')" stop-opacity="0.38"/>' +
      '<stop offset="1" stop-color="var(--chart-' + tone + ')" stop-opacity="0.03"/></linearGradient></defs>' +
      '<line x1="0" y1="' + gridY1 + '" x2="' + width + '" y2="' + gridY1 + '" stroke="var(--line)" stroke-dasharray="3 4"/>' +
      '<line x1="0" y1="' + gridY2 + '" x2="' + width + '" y2="' + gridY2 + '" stroke="var(--line)" stroke-dasharray="3 4"/>' +
      '<path class="chart-area" d="' + area + '" fill="url(#' + gradientId + ')"/>' +
      '<path class="chart-line" d="' + path + '" stroke="var(--chart-' + tone + ')" stroke-width="2" fill="none" stroke-linecap="round"/>' +
      '<circle class="chart-dot-glow" cx="' + lastPt[0] + '" cy="' + lastPt[1] + '" r="5" fill="var(--chart-' + tone + ')"/>' +
      '<circle class="chart-dot" cx="' + lastPt[0] + '" cy="' + lastPt[1] + '" r="2.5" fill="var(--chart-' + tone + ')"/>' +
      '</svg>';
  }

  /* Animated sinusoidal wave usage bar (profile cards). */
  function wave(share, width, height) {
    const w = width || 300, h = height || 12;
    const p = Math.max(0, Math.min(100, Math.round((Number(share) || 0) * 100)));
    const fillW = Math.max(8, w * p / 100);
    const clipId = 'wave-clip-' + Math.round(Math.random() * 1e6);
    let sine = 'M0 ' + (h / 2);
    for (let x = 0; x <= w + 60; x += 20) {
      const y = (h / 2) + (x % 40 === 0 ? -2.2 : 2.2);
      sine += ' Q' + (x + 10) + ' ' + y + ' ' + (x + 20) + ' ' + (h / 2);
    }
    return '<defs><clipPath id="' + clipId + '"><rect x="0" y="0" width="' + fillW + '" height="' + h + '" rx="' + (h / 2) + '"/></clipPath></defs>' +
      '<rect x="0" y="' + ((h - 6) / 2) + '" width="' + w + '" height="6" rx="3" class="wave-track"/>' +
      '<g clip-path="url(#' + clipId + ')">' +
        '<rect x="0" y="' + ((h - 6) / 2) + '" width="' + fillW + '" height="6" rx="3" class="wave-fill" opacity="0.28"/>' +
        '<path class="wave-sine" d="' + sine + '" fill="none" stroke="var(--primary)" stroke-width="3" stroke-linecap="round"/>' +
      '</g>';
  }

  function letterTile(name, cls) {
    const text = String(name || '?').trim();
    const first = text ? text.charAt(0).toUpperCase() : '?';
    return '<span class="letter-tile ' + (cls || '') + '">' + esc(first) + '</span>';
  }

  /* API-key prompt for backends that answer 401. Top bubble instead of a
   * full-screen scrim; resolves with the typed secret or null on dismiss.
   * Persistence and the 401 dedup stay with api.js / comm.js. */
  function promptSecret(message) {
    return new Promise(function (resolve) {
      let settled = false;
      let closePop = function () {};
      function finish(value) {
        if (settled) return;
        settled = true;
        closePop();
        resolve(value);
      }
      showPopover(null,
        '<form class="secret-form" novalidate>' +
          '<div class="popover-title">WebUI 登录密钥</div>' +
          '<div class="popover-note">' + esc(message || '请输入 WebUI 登录密钥后继续。') + '</div>' +
          '<input class="input" type="password" autocomplete="current-password" placeholder="登录密钥" aria-label="登录密钥">' +
          '<div class="popover-actions">' +
            '<button class="btn btn-sm" type="button" data-cancel>取消</button>' +
            '<button class="btn btn-sm is-primary" type="submit">确定</button>' +
          '</div>' +
        '</form>',
        function (card, close) {
          closePop = close;
          const form = $('form', card);
          const input = $('input', card);
          $('[data-cancel]', card).addEventListener('click', function () { finish(null); });
          form.addEventListener('submit', function (event) {
            event.preventDefault();
            const value = input.value.trim();
            if (value) finish(value);
          });
          window.setTimeout(function () { input.focus(); }, 30);
        },
        { placement: 'top', outsideClose: false, onDismiss: function () { finish(null); } });
    });
  }

  /* One renderer for DNS query records, shared by「DNS 查询」and「DNS 引擎」.
   * Both pages used to hand-roll a 7-column table with page-specific CSS;
   * a single list row keeps phones readable and keeps the two views in sync. */
  function dnsRecordList(list, opts) {
    opts = opts || {};
    return '<div class="list">' + list.map(function (row) {
      const flags = (row.cached ? '<span class="chip">' + (row.stale ? '过期刷新' : '缓存') + '</span>' : '') +
        (row.result === '查询失败' ? '<span class="chip is-warn">失败</span>' : '');
      const via = opts.via === 'upstream' ? (row.upstream || row.origin || '') : (row.origin || '');
      const meta = '<span class="chip chip-plain">' + esc(row.qtype || '—') + '</span>' +
        (via ? '<span class="chip chip-plain">' + esc(via) + '</span>' : '') + flags;
      const foot = esc(clock(row.time)) + (row.source ? ' · ' + esc(row.source) : '') +
        ' · ' + (row.elapsed || 0) + ' ms';
      return '<div class="list-row"><div class="list-main">' +
        '<div class="list-title" title="' + esc(row.domain) + '">' + esc(row.domain) + '</div>' +
        '<div class="list-meta">' + meta + '</div>' +
        '<div class="list-sub is-wrap">' + esc(row.result || '—') + '</div>' +
        '<div class="list-sub">' + foot + '</div>' +
      '</div></div>';
    }).join('') + '</div>';
  }

  return {
    $: $, $$: $$, esc: esc, bytes: bytes, splitBytes: splitBytes, rate: rate,
    count: count, duration: duration, clock: clock, delayTone: delayTone,
    every: every, stop: stop, stopAll: stopAll, debounce: debounce,
    toast: toast, openSheet: openSheet, closeSheet: closeSheet, confirmSheet: confirmSheet,
    showPopover: showPopover, setSwitch: setSwitch, isSwitchOn: isSwitchOn,
    switchHtml: switchHtml, head: head, empty: empty, skeletonRows: skeletonRows,
    pressable: pressable, countUp: countUp, renderChart: renderChart, wave: wave,
    letterTile: letterTile, promptSecret: promptSecret, dnsRecordList: dnsRecordList
  };
})();
