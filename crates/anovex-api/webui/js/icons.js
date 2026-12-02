/* FlClash WebUI — icons via the Material Symbols variable font, the same
 * icon system the Flutter client renders. Icon "drawing" is done by the
 * font's ligatures: an icon is simply the icon name as text, so what shows
 * here matches the upstream app 1:1. `icon(name, size)` keeps the legacy
 * string API used across the views. */
window.FlClashIcons = (function () {
  'use strict';

  /* name → Material Symbols ligature name (upstream client equivalents). */
  const MAP = {
    dashboard: 'dashboard',
    proxies: 'language',
    profiles: 'description',
    requests: 'schedule',
    tools: 'work',
    edit: 'edit',
    check: 'check_circle',
    pause: 'pause',
    play: 'play_arrow',
    stop: 'stop_circle',
    arrowUp: 'north',
    arrowDown: 'south',
    shuffle: 'shuffle',
    shield: 'security',
    verified: 'verified_user',
    copy: 'content_copy',
    devices: 'devices',
    memory: 'memory',
    layers: 'layers',
    bolt: 'bolt',
    swap: 'swap_vert',
    search: 'search',
    close: 'close',
    chevron: 'chevron_right',
    plus: 'add',
    trash: 'delete',
    refresh: 'autorenew',
    sync: 'sync',
    dns: 'dns',
    settings: 'settings',
    info: 'info',
    down: 'download',
    split: 'alt_route',
    target: 'adjust',
    status: 'monitor_heart',
    speed: 'speed',
    theme: 'dark_mode',
    sun: 'light_mode',
    auto: 'brightness_auto',
    menu: 'menu',
    sidebar: 'left_panel_close',
    sidebarOpen: 'left_panel_open',
    file: 'description',
    history: 'history',
    key: 'vpn_key',
    globe: 'public',
    wifi: 'wifi',
    language: 'translate',
    palette: 'palette',
    update: 'system_update_alt',
    backup: 'archive',
    restore: 'restore',
    upload: 'upload',
    folder: 'folder_open',
    clock: 'schedule',
    warning: 'warning',
    tune: 'tune',
    acl: 'shield',
    dashboardPanel: 'web'
  };

  function svg(name, size) {
    const s = size || 24;
    return '<span class="ms" style="font-size:' + s + 'px;width:' + s + 'px;height:' + s + 'px">' +
      (MAP[name] || 'help') + '</span>';
  }

  function mount(root) {
    (root || document).querySelectorAll('[data-icon]').forEach(function (node) {
      const name = node.getAttribute('data-icon');
      const size = node.getAttribute('data-icon-size');
      node.innerHTML = svg(name, size);
    });
  }

  /* Smooth 10-petal Material 3 rosette path (G1 continuous, zero sharp kinks)
   * used by the status FAB and country badge. */
  const FLOWER_PATH = (function () {
    const N = 60;
    const pts = [];
    for (let i = 0; i < N; i++) {
      const t = (i / N) * Math.PI * 2 - Math.PI / 2;
      const r = 44.5 + 3.8 * Math.cos(10 * (t + Math.PI / 2));
      pts.push([50 + r * Math.cos(t), 50 + r * Math.sin(t)]);
    }
    let d = '';
    for (let i = 0; i < N; i++) {
      const p0 = pts[i];
      const p1 = pts[(i + 1) % N];
      const mx = ((p0[0] + p1[0]) / 2).toFixed(2);
      const my = ((p0[1] + p1[1]) / 2).toFixed(2);
      if (i === 0) d += 'M' + mx + ' ' + my;
      else d += ' Q' + p0[0].toFixed(2) + ' ' + p0[1].toFixed(2) + ' ' + mx + ' ' + my;
    }
    const last = pts[0];
    const firstMidX = ((pts[0][0] + pts[1][0]) / 2).toFixed(2);
    const firstMidY = ((pts[0][1] + pts[1][1]) / 2).toFixed(2);
    return d + ' Q' + last[0].toFixed(2) + ' ' + last[1].toFixed(2) + ' ' + firstMidX + ' ' + firstMidY + 'Z';
  })();

  /* Flower/rosette blob used by the big pause button and country badge. */
  function flower(size, cls, withOrbit) {
    const s = size || 96;
    const orbit = withOrbit
      ? '<circle class="flower-orbit" cx="50" cy="50" r="33.5" fill="none" stroke="rgba(255,255,255,0.28)" stroke-width="1.4" stroke-dasharray="4 7" stroke-linecap="round"/>'
      : '';
    return '<svg class="' + (cls || '') + '" viewBox="0 0 100 100" width="' + s + '" height="' + s + '" aria-hidden="true">' +
      '<path fill="currentColor" d="' + FLOWER_PATH + '"/>' + orbit + '</svg>';
  }

  /* Custom-drawn crisp vector Play / Pause glyphs for the status FAB. */
  function fabGlyph(running) {
    if (running) {
      return '<svg class="fab-svg" viewBox="0 0 28 28" width="28" height="28" aria-hidden="true">' +
        '<rect x="6.5" y="5.5" width="5" height="17" rx="2.5" fill="currentColor"/>' +
        '<rect x="16.5" y="5.5" width="5" height="17" rx="2.5" fill="currentColor"/>' +
        '</svg>';
    }
    return '<svg class="fab-svg" viewBox="0 0 28 28" width="28" height="28" aria-hidden="true">' +
      '<path fill="currentColor" d="M8.5 6.4c0-1.2 1.3-1.9 2.3-1.3l11.6 7.6c.9.6.9 2 0 2.6l-11.6 7.6c-1 .6-2.3-.1-2.3-1.3V6.4z"/>' +
      '</svg>';
  }

  /* Custom-drawn animated ECG heartbeat SVG for the status card header. */
  function statusPulse() {
    return '<svg class="ecg-svg" viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden="true">' +
      '<rect x="2.5" y="4" width="19" height="16" rx="4" stroke="currentColor" stroke-width="1.7" stroke-opacity="0.35"/>' +
      '<path class="ecg-line" d="M4.5 12.5h3.4l1.8-4.2 2.4 7.8 2.1-5.2 1.4 1.6h3.9" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>' +
      '</svg>';
  }

  return { svg: svg, mount: mount, flower: flower, fabGlyph: fabGlyph, statusPulse: statusPulse, map: MAP };
})();
