/* View: 内核参数 — testing / recovery / cache_file / log / clash_api / v2ray_api.
 *
 * These sections used to be config-file-only. The backend exposes them over
 * GET|PUT /config/sections, merges the patch into the live TOML and lets the
 * real core parser validate the result, so every control here has a real path
 * to disk (and the save reports `restartRequired` honestly). */
(function () {
  'use strict';

  const ui = window.ANOVEXUI;
  const icon = window.ANOVEXIcons.svg;

  function kernelAdvanced(ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page';
    let data = {};
    let dirty = false;

    function field(label, desc, control) {
      return '<div class="form-field"><div class="form-label">' + label + '</div>' +
        (desc ? '<div class="form-help">' + desc + '</div>' : '') +
        '<div class="form-field-body">' + control + '</div></div>';
    }
    function toggle(label, desc, key) {
      return '<div class="form-field is-switch"><div class="form-field-copy">' +
        '<div class="form-label">' + label + '</div>' +
        (desc ? '<div class="form-help">' + desc + '</div>' : '') + '</div>' +
        '<button class="switch" role="switch" aria-checked="false" data-k="' + key + '" type="button"><span class="thumb"></span></button></div>';
    }
    function text(key, placeholder, type) {
      return '<input class="input" type="' + (type || 'text') + '" data-k="' + key + '" placeholder="' + (placeholder || '') + '">';
    }
    function select(key, options) {
      return '<select class="select" data-k="' + key + '">' + options.map(function (o) {
        return '<option value="' + o[0] + '">' + o[1] + '</option>';
      }).join('') + '</select>';
    }

    root.innerHTML =
      '<div class="page-toolbar">' +
        '<div class="grow muted" data-role="state">读取中…</div>' +
        '<button class="btn is-primary" data-act="save" type="button">' + icon('check', 16) + '保存</button>' +
      '</div>' +
      '<div class="form-stack">' +
        '<section class="card"><div class="card-head"><span class="glyph" data-icon="bolt"></span>' +
          '<span class="card-title">自动测速</span><span class="card-end muted">testing</span></div>' +
          toggle('启用自动测速', '按周期探测节点延迟与可用性，供 url-test / fallback 分组选路', 'testing.enabled') +
          field('周期 <code class="field-key">interval</code>', '两次测速之间的间隔，如 5m / 300s', text('testing.interval', '5m')) +
          field('单次超时 <code class="field-key">timeout</code>', '单个节点探测超时，如 5s', text('testing.timeout', '5s')) +
          field('并发度 <code class="field-key">parallelism</code>', '同一轮同时探测的节点数', text('testing.parallelism', '16', 'number')) +
          field('测速地址 <code class="field-key">test_url</code>', '返回 204/200 即可，建议用小型 gstatic 探测点', text('testing.test_url', 'https://www.gstatic.com/generate_204')) +
          '<div class="form-field"><div class="form-label">探测项</div>' +
            '<div class="form-help">按需关闭以减少开销；ICMP 需要 root</div></div>' +
          '<div class="chip-row" data-role="test-kinds">' +
            ['dns', 'tcp', 'tls', 'http', 'quic', 'udp', 'icmp', 'download'].map(function (kind) {
              return '<button class="chip chip-toggle" data-k="testing.test_' + kind + '" type="button">' + kind + '</button>';
            }).join('') + '</div>' +
          field('历史容量 <code class="field-key">history_capacity</code>', '保留最近多少个采样点', text('testing.history_capacity', '10', 'number')) +
          field('降级阈值 <code class="field-key">degraded_rtt_ms</code>', '延迟超过该值标记为降级（毫秒）', text('testing.degraded_rtt_ms', '800', 'number')) +
          field('不可用丢包率 <code class="field-key">unhealthy_loss_ratio</code>', '0~1，丢包超过该比例判为不可用', text('testing.unhealthy_loss_ratio', '0.3', 'number')) +
        '</section>' +
        '<section class="card"><div class="card-head"><span class="glyph" data-icon="shield"></span>' +
          '<span class="card-title">故障恢复</span><span class="card-end muted">recovery</span></div>' +
          toggle('启用自动恢复', '配置重载/启动失败时按策略重试并回滚', 'recovery.enabled') +
          field('最大重试 <code class="field-key">max_retries</code>', '', text('recovery.max_retries', '3', 'number')) +
          field('重试间隔 <code class="field-key">retry_interval</code>', '如 2s / 500ms', text('recovery.retry_interval', '2s')) +
          field('退避算法 <code class="field-key">backoff</code>', 'exponential 指数 / linear 线性 / fixed 固定', select('recovery.backoff', [['exponential', 'exponential'], ['linear', 'linear'], ['fixed', 'fixed']])) +
          field('退避上限 <code class="field-key">max_backoff</code>', '如 1m', text('recovery.max_backoff', '1m')) +
          field('冷却时间 <code class="field-key">cooldown</code>', '连续失败后的静默期，如 30s', text('recovery.cooldown', '30s')) +
          field('熔断阈值 <code class="field-key">breaker_threshold</code>', '连续失败多少次触发熔断', text('recovery.breaker_threshold', '3', 'number')) +
          toggle('恢复 DNS', '回滚时恢复 DNS 接管状态', 'recovery.restore_dns') +
          toggle('恢复路由', '回滚时恢复策略路由与 ip rule', 'recovery.restore_routes') +
          toggle('恢复网卡', '回滚时恢复 TUN / 网卡状态', 'recovery.restore_interfaces') +
        '</section>' +
        '<section class="card"><div class="card-head"><span class="glyph" data-icon="database"></span>' +
          '<span class="card-title">DNS 缓存持久化</span><span class="card-end muted">experimental.cache_file</span></div>' +
          toggle('启用', '把 DNS 缓存写入磁盘，重启后仍命中', 'cacheFile.enabled') +
          field('缓存文件 <code class="field-key">path</code>', '留空使用默认路径（配置目录下 cache.db）', text('cacheFile.path', '/etc/anovex/cache.db')) +
          field('缓存 ID <code class="field-key">cache_id</code>', '更换该值会让旧缓存整体失效', text('cacheFile.cache_id', 'anovex')) +
          toggle('写入 DNS 记录', '缓存真实解析结果（store_dns）', 'cacheFile.store_dns') +
          field('落盘间隔 <code class="field-key">flush_interval</code>', '如 1m；留空使用默认值', text('cacheFile.flush_interval', '1m')) +
        '</section>' +
        '<section class="card"><div class="card-head"><span class="glyph" data-icon="file"></span>' +
          '<span class="card-title">日志</span><span class="card-end muted">log</span></div>' +
          field('级别 <code class="field-key">level</code>', '', select('log.level', [['trace', 'trace'], ['debug', 'debug'], ['info', 'info'], ['warn', 'warn'], ['error', 'error']])) +
          field('格式 <code class="field-key">format</code>', 'text 便于阅读，json 便于采集', select('log.format', [['text', 'text'], ['json', 'json']])) +
          field('输出文件 <code class="field-key">output</code>', '留空输出到 stderr（由 procd 收集）', text('log.output', '/var/log/anovex.log')) +
          toggle('时间戳', '每行日志带时间', 'log.timestamp') +
          toggle('禁用日志', '完全关闭日志输出，排障时不要开', 'log.disabled') +
        '</section>' +
        '<section class="card"><div class="card-head"><span class="glyph" data-icon="plugins"></span>' +
          '<span class="card-title">API 与集成</span><span class="card-end muted">clash_api / v2ray_api</span></div>' +
          field('控制接口 <code class="field-key">external_controller</code>', 'Clash 兼容 API 监听地址，如 0.0.0.0:9090', text('clashApi.external_controller', '0.0.0.0:9090')) +
          field('API 密钥 <code class="field-key">secret</code>', '留空表示不校验；修改后需要重新登录 WebUI', text('clashApi.secret', '')) +
          field('透明代理 Hook <code class="field-key">transparent_hook</code>', '宿主机脚本路径，REDIRECT/TPROXY 由它下发 nft 规则', text('clashApi.transparent_hook', '/usr/libexec/anovex/proxy-rules.sh')) +
          field('外部 UI 目录 <code class="field-key">external_ui</code>', '留空使用内置 WebUI', text('clashApi.external_ui', '')) +
          field('v2ray 统计接口 <code class="field-key">listen</code>', 'gRPC StatsService，如 127.0.0.1:10085；留空关闭', text('v2rayApi.listen', '127.0.0.1:10085')) +
        '</section>' +
      '</div>';

    const stateLine = ui.$('[data-role="state"]', root);
    const controls = {};
    ui.$$('[data-k]', root).forEach(function (el) {
      controls[el.getAttribute('data-k')] = el;
    });

    /* Defaults the core applies when a key is absent, so a fresh config does
     * not render every switch as "off". */
    const DEFAULTS = {
      'testing.enabled': true,
      'testing.test_dns': true, 'testing.test_tcp': true, 'testing.test_tls': true,
      'testing.test_http': true, 'testing.test_quic': true, 'testing.test_udp': true,
      'testing.test_icmp': true, 'testing.test_download': true,
      'recovery.enabled': true,
      'recovery.restore_dns': true, 'recovery.restore_routes': true,
      'recovery.restore_interfaces': true,
      'cacheFile.enabled': false, 'cacheFile.store_dns': true,
      'log.timestamp': true, 'log.disabled': false
    };

    function getPath(obj, path) {
      return path.split('.').reduce(function (acc, key) {
        return acc && typeof acc === 'object' ? acc[key] : undefined;
      }, obj);
    }
    function setSwitch(el, on) {
      el.classList.toggle('is-on', !!on);
      el.setAttribute('aria-checked', on ? 'true' : 'false');
    }
    function isOn(el) { return el.classList.contains('is-on'); }

    function fill() {
      Object.keys(controls).forEach(function (key) {
        const el = controls[key];
        let value = getPath(data, key);
        if (value === undefined && Object.prototype.hasOwnProperty.call(DEFAULTS, key)) {
          value = DEFAULTS[key];
        }
        if (el.classList.contains('switch')) {
          setSwitch(el, value === true);
        } else if (el.classList.contains('chip-toggle')) {
          setSwitch(el, value === true);
        } else if (el.tagName === 'SELECT') {
          if (value != null && !Array.prototype.some.call(el.options, function (o) { return o.value === String(value); })) {
            const opt = document.createElement('option');
            opt.value = String(value);
            opt.textContent = String(value);
            el.appendChild(opt);
          }
          if (value != null) el.value = String(value);
        } else {
          el.value = value == null ? '' : String(value);
        }
      });
      dirty = false;
      paintDirty();
    }

    function paintDirty() {
      const button = ui.$('[data-act="save"]', root);
      if (button) button.classList.toggle('is-dirty', dirty);
    }

    function num(v) {
      const s = String(v == null ? '' : v).trim();
      if (!s) return null;
      const n = Number(s);
      return Number.isFinite(n) ? n : null;
    }
    function str(v) {
      const s = String(v == null ? '' : v).trim();
      return s ? s : null;
    }
    function duration(v) {
      const s = String(v == null ? '' : v).trim();
      return s ? s : null;
    }

    function collect() {
      const body = { testing: {}, recovery: {}, cacheFile: {}, log: {}, clashApi: {}, v2rayApi: {} };
      const t = body.testing;
      t.enabled = isOn(controls['testing.enabled']);
      ['interval', 'timeout', 'test_url'].forEach(function (k) {
        const v = k === 'test_url' ? str(controls['testing.' + k].value) : duration(controls['testing.' + k].value);
        if (v != null) t[k] = v;
      });
      ['parallelism', 'history_capacity', 'degraded_rtt_ms'].forEach(function (k) {
        const v = num(controls['testing.' + k].value);
        if (v != null) t[k] = v;
      });
      const loss = num(controls['testing.unhealthy_loss_ratio'].value);
      if (loss != null) t.unhealthy_loss_ratio = loss;
      ['dns', 'tcp', 'tls', 'http', 'quic', 'udp', 'icmp', 'download'].forEach(function (k) {
        t['test_' + k] = isOn(controls['testing.test_' + k]);
      });

      const r = body.recovery;
      r.enabled = isOn(controls['recovery.enabled']);
      ['max_retries', 'breaker_threshold'].forEach(function (k) {
        const v = num(controls['recovery.' + k].value);
        if (v != null) r[k] = v;
      });
      ['retry_interval', 'max_backoff', 'cooldown'].forEach(function (k) {
        const v = duration(controls['recovery.' + k].value);
        if (v != null) r[k] = v;
      });
      r.backoff = controls['recovery.backoff'].value;
      r.restore_dns = isOn(controls['recovery.restore_dns']);
      r.restore_routes = isOn(controls['recovery.restore_routes']);
      r.restore_interfaces = isOn(controls['recovery.restore_interfaces']);

      const c = body.cacheFile;
      c.enabled = isOn(controls['cacheFile.enabled']);
      ['path', 'cache_id', 'flush_interval'].forEach(function (k) {
        const v = k === 'flush_interval' ? duration(controls['cacheFile.' + k].value) : str(controls['cacheFile.' + k].value);
        if (v != null) c[k] = v;
      });
      c.store_dns = isOn(controls['cacheFile.store_dns']);

      const l = body.log;
      l.level = controls['log.level'].value;
      l.format = controls['log.format'].value;
      const output = str(controls['log.output'].value);
      if (output != null) l.output = output;
      l.timestamp = isOn(controls['log.timestamp']);
      l.disabled = isOn(controls['log.disabled']);

      const a = body.clashApi;
      ['external_controller', 'secret', 'transparent_hook', 'external_ui'].forEach(function (k) {
        const v = str(controls['clashApi.' + k].value);
        if (v != null) a[k] = v;
      });
      const v2 = str(controls['v2rayApi.listen'].value);
      if (v2 != null) body.v2rayApi.listen = v2;

      return body;
    }

    ui.$$('.switch, .chip-toggle', root).forEach(function (el) {
      el.addEventListener('click', function () {
        setSwitch(el, !isOn(el));
        dirty = true;
        paintDirty();
      });
    });
    ui.$$('input[data-k], select[data-k]', root).forEach(function (el) {
      el.addEventListener('input', function () { dirty = true; paintDirty(); });
      el.addEventListener('change', function () { dirty = true; paintDirty(); });
    });

    function load() {
      return api.configSections().then(function (reply) {
        data = reply || {};
        fill();
        stateLine.textContent = '参数直接写入配置文件，保存后按需重启内核';
      }).catch(function (error) {
        stateLine.textContent = '读取失败：' + (error.message || error);
      });
    }

    ui.$('[data-act="save"]', root).addEventListener('click', function (event) {
      const button = event.currentTarget;
      if (button.disabled) return;
      const body = collect();
      button.disabled = true;
      button.classList.add('is-busy');
      button.textContent = '保存中…';
      api.saveConfigSections(body)
        .then(function (reply) {
          data = Object.assign({}, data, body);
          dirty = false;
          paintDirty();
          const warnings = (reply && reply.warnings) || [];
          if (warnings.length) ui.toast('已保存（' + warnings.join('；') + '）', 'warn');
          else if (reply && (reply.restarting || reply.restartRequired)) ui.toast('已保存，内核正在重载', 'ok');
          else ui.toast('已保存', 'ok');
          return load();
        })
        .catch(function (error) { ui.toast('保存失败：' + error.message, 'error'); })
        .then(function () {
          button.disabled = false;
          button.classList.remove('is-busy');
          button.innerHTML = icon('check', 16) + '保存';
        });
    });

    load();
    return root;
  }

  window.ANOVEXViews = window.ANOVEXViews || {};
  window.ANOVEXViews.kernelAdvanced = kernelAdvanced;
})();
