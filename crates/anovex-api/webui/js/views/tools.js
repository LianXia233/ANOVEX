/* View: 工具 — aggregate entries + maintenance actions (all real). */
(function () {
  'use strict';

  const ui = window.ANOVEXUI;
  const icon = window.ANOVEXIcons.svg;

  function tools(ctx) {
    const root = document.createElement('div');
    root.className = 'view page';
    const items = [
      ['dns', 'DNS 查询', '内核 DNS 解析日志与手动查询', 'dns'],
      ['dnsEngine', 'DNS 引擎', '上游延迟/成功率、缓存命中与热门域名排名', 'tune'],
      ['logs', '运行日志', '内核事件与排障信息', 'logs'],
      ['rules', '规则', '当前生效的分流规则', 'split'],
      ['requests', '实时连接', '当前活动连接与流量', 'requests'],
      ['settings', '设置', '网络、内核与外观参数', 'settings'],
      ['backup', '备份与恢复', '快照、下载与一键恢复配置', 'backup'],
      ['mixin', '配置混入', '规则/DNS 覆写与合并预览', 'tune'],
      ['acl', '访问控制', '局域网黑白名单与端口/网段排除', 'acl'],
      ['dnsAdvanced', 'DNS 进阶', 'Fallback、分组解析与分域名策略', 'dns'],
      ['dnsNative', 'DNS 原生配置', '完整 DnsOptions：策略/缓存/乐观/预热/分组/规则/服务端监听', 'tune'],
      ['kernelAdvanced', '内核参数', '自动测速、故障恢复、DNS 缓存落盘、日志与 API 接口', 'tune'],
      ['warp', 'Cloudflare WARP', '注册设备、扫描端点并生成 WARP 出站配置', 'proxies']
    ];
    root.innerHTML = '<div class="tool-grid">' + items.map(function (item) {
      return '<button class="tool-card" data-go="' + item[0] + '" type="button">' +
        '<span class="tile-icon" data-icon="' + item[3] + '"></span>' +
        '<span class="col" style="align-items:flex-start;gap:2px"><span class="tool-title">' + item[1] + '</span>' +
        '<span class="tool-desc">' + item[2] + '</span></span>' +
        '<span class="chevron" data-icon="chevron"></span></button>';
    }).join('') + '</div>' +
      '<section class="card"><div class="card-head"><span class="glyph" data-icon="tools"></span><span class="card-title">维护</span></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">重启内核</div><div class="row-desc">重新加载配置并重建所有连接</div></div>' +
          '<button class="btn" data-act="restart" type="button">重启</button></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">更新当前订阅</div><div class="row-desc">重新下载、转换并重载启用中的配置</div></div>' +
          '<button class="btn" data-act="refresh" type="button">更新</button></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">清空 DNS 缓存</div><div class="row-desc">清除 fake-ip 与解析缓存</div></div>' +
          '<button class="btn" data-act="flush" type="button">清空</button></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">更新 Geo 数据</div><div class="row-desc">由内核下载最新 GeoIP / GeoSite 数据库</div></div>' +
          '<button class="btn" data-act="geo" type="button">更新</button></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">导出诊断</div><div class="row-desc">系统、内核、路由与 DNS 状态快照（自动脱敏）</div></div>' +
          '<button class="btn" data-act="diagnostics" type="button">导出</button></div>' +
      '</section>' +
      '<section class="card" data-role="probe-card"><div class="card-head"><span class="glyph" data-icon="dns"></span><span class="card-title">网络诊断</span></div>' +
        '<div class="dns-note">从路由器直接测试 DNS / TCP / TLS / HTTP / ICMP，不经过当前代理节点。目标支持 URL、host:port 与 IP 字面量。</div>' +
        '<div class="probe-form">' +
          '<label class="probe-field"><span class="probe-label">测试模式</span>' +
            '<select class="select" data-role="probe-mode" aria-label="测试模式">' +
              '<option value="https">HTTPS</option><option value="http">HTTP</option>' +
              '<option value="tcp">TCP</option><option value="tls">TLS</option><option value="dns">DNS</option><option value="icmp">ICMP</option>' +
            '</select></label>' +
          '<label class="probe-field is-wide"><span class="probe-label">目标</span>' +
            '<input class="input" data-role="probe-target" placeholder="https://www.gstatic.com/generate_204" autocapitalize="off" autocomplete="off" spellcheck="false"></label>' +
          '<label class="probe-field" data-role="dns-server-field" hidden><span class="probe-label">DNS 服务器</span>' +
            '<input class="input" data-role="probe-dns" value="127.0.0.1:1053" autocapitalize="off" autocomplete="off" spellcheck="false"></label>' +
          '<label class="probe-field" data-role="dns-type-field" hidden><span class="probe-label">记录类型</span>' +
            '<select class="select" data-role="probe-qtype" aria-label="记录类型">' +
              '<option>A</option><option>AAAA</option><option>CNAME</option><option>MX</option>' +
              '<option>TXT</option><option>NS</option><option>SRV</option><option>PTR</option></select></label>' +
        '</div>' +
        '<div class="probe-actions"><span class="probe-hint" data-role="probe-hint">URL / host:port / 域名</span>' +
          '<button class="btn is-primary" data-act="probe" type="button">开始探测</button></div>' +
        '<pre class="probe-result" data-role="probe-result">尚未运行</pre>' +
      '</section>' +
      '<section class="card"><div class="card-head"><span class="glyph" data-icon="info"></span><span class="card-title">关于</span></div>' +
        '<div class="kv"><span class="k">应用版本</span><span class="v" data-role="version">—</span></div>' +
        '<div class="kv"><span class="k">内核版本</span><span class="v" data-role="core">—</span></div>' +
        '<div class="kv"><span class="k">后端</span><span class="v">anovex-api (Rust/Tokio)</span></div>' +
        '<div class="kv"><span class="k">WebUI</span><span class="v">ANOVEX WebUI · LuCI</span></div>' +
      '</section>';

    ui.$$('[data-icon]', root);
    window.ANOVEXIcons.mount(root);

    ui.$$('[data-go]', root).forEach(function (button) {
      button.addEventListener('click', function () { ctx.navigate(button.getAttribute('data-go')); });
    });

    const status = ctx.state.status || {};
    ui.$('[data-role="version"]', root).textContent = status.apiVersion || '—';
    ui.$('[data-role="core"]', root).textContent = status.coreVersion || '—';
    // Live controller version wins over the sampled status; when the core is
    // stopped say so instead of leaving a stale or empty value.
    ctx.api.version().then(function (info) {
      const node = ui.$('[data-role="core"]', root);
      if (!node) return;
      if (info && info.running === false) node.textContent = '未运行';
      else if (info && info.version) node.textContent = info.version;
    }).catch(function () { /* keep sampled value */ });

    ui.$('[data-act="geo"]', root).addEventListener('click', function () {
      const button = this;
      button.disabled = true;
      button.textContent = '更新中…';
      const done = function (ok, message) {
        button.disabled = false;
        button.textContent = '更新';
        ui.toast(message, ok ? 'ok' : 'error');
      };
      ctx.api.geoUpdate().then(function (reply) {
        if (reply && reply.taskId && ctx.comm) {
          return ctx.comm.waitTask(reply.taskId, 120000).then(function (task) {
            if (task && task.state === 'failed') throw new Error(task.error || '更新失败');
            done(true, 'Geo 数据已更新');
          });
        }
        done(true, 'Geo 数据更新已提交');
      }).catch(function (error) { done(false, '更新失败: ' + error.message); });
    });

    ui.$('[data-act="restart"]', root).addEventListener('click', function () {
      const button = this;
      button.disabled = true;
      ctx.api.service('restart')
        .then(function () { ui.toast('内核已重启', 'ok'); return ctx.refreshStatus(); })
        .catch(function (error) { ui.toast('重启失败: ' + error.message, 'error'); })
        .then(function () { button.disabled = false; });
    });

    ui.$('[data-act="refresh"]', root).addEventListener('click', function () {
      const button = this;
      const active = (ctx.state.profiles || []).find(function (item) { return item.active; });
      if (!active) { ui.toast('没有启用的配置', 'error'); return; }
      button.disabled = true;
      ctx.api.updateProfile(active.id)
        .then(function () { ui.toast('订阅已更新并重载', 'ok'); return ctx.refreshStatus(); })
        .catch(function (error) { ui.toast('更新失败: ' + error.message, 'error'); })
        .then(function () { button.disabled = false; });
    });

    ui.$('[data-act="flush"]', root).addEventListener('click', function () {
      ctx.api.flushDns()
        .then(function () { ui.toast('DNS 缓存已清空', 'ok'); })
        .catch(function (error) { ui.toast('清空失败: ' + error.message, 'error'); });
    });

    ui.$('[data-act="diagnostics"]', root).addEventListener('click', function () {
      const button = this;
      button.disabled = true;
      button.textContent = '生成中…';
      ctx.api.diagnostics().then(function (data) {
        const text = (data && data.text) || '';
        if (!text) throw new Error('诊断内容为空');
        const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
        const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
        const href = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = href;
        a.download = 'anovex-diagnostics-' + stamp + '.txt';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(function () { URL.revokeObjectURL(href); }, 4000);
        ui.toast('诊断已导出', 'ok');
      }).catch(function (error) {
        ui.toast('导出失败: ' + error.message, 'error');
      }).then(function () {
        button.disabled = false;
        button.textContent = '导出';
      });
    });

    const modeSelect = ui.$('[data-role="probe-mode"]', root);
    const targetInput = ui.$('[data-role="probe-target"]', root);
    const dnsServerField = ui.$('[data-role="dns-server-field"]', root);
    const dnsTypeField = ui.$('[data-role="dns-type-field"]', root);
    const hint = ui.$('[data-role="probe-hint"]', root);
    const resultBox = ui.$('[data-role="probe-result"]', root);

    /* The DNS form starts on the address the engine actually listens on; the probing server
     * defaults to the loopback resolver when the status snapshot knows it. */
    const dnsServerInput = ui.$('[data-role="probe-dns"]', root);
    const knownListen = (ctx.state && ctx.state.status && ctx.state.status.dnsListen) || '';
    if (knownListen) dnsServerInput.value = knownListen;

    const MODE_HINTS = {
      https: ['https:// 或 host[:port][/path]', 'https://www.gstatic.com/generate_204'],
      http: ['http:// 或 host[:port][/path]', 'http://connect.rom.miui.com/generate_204'],
      tls: ['host[:port]，默认 443', 'www.cloudflare.com'],
      tcp: ['host:port，默认 443', '1.1.1.1:443'],
      icmp: ['IPv4 / IPv6 / 域名', '1.1.1.1'],
      dns: ['域名，例如 example.com', 'example.com']
    };

    /* Every mode ships a working default target. Relying on the placeholder alone made the
     * button look dead: tapping 开始探测 with an "empty" (placeholder-only) field only showed
     * a toast, which is easy to miss on a phone. */
    let lastDefault = '';
    function syncProbeMode() {
      const mode = modeSelect.value;
      const dns = mode === 'dns';
      [dnsServerField, dnsTypeField].forEach(function (node) {
        node.hidden = !dns;
      });
      const spec = MODE_HINTS[mode] || MODE_HINTS.https;
      hint.textContent = spec[0];
      targetInput.placeholder = spec[1];
      if (!targetInput.value || targetInput.value === lastDefault) {
        targetInput.value = spec[1];
      }
      lastDefault = spec[1];
    }
    modeSelect.addEventListener('change', syncProbeMode);
    syncProbeMode();

    function round(value) {
      const n = Number(value);
      if (!isFinite(n)) return '—';
      return (Math.round(n * 10) / 10).toString();
    }

    function showProbe(data) {
      if (!data) { resultBox.textContent = '无结果'; resultBox.classList.remove('is-ok', 'is-bad'); return; }
      const lines = [];
      const native = data.nativeResult || {};
      if (data.error) {
        lines.push('✗ 失败 · ' + (data.error.code || 'ERROR'));
        lines.push(data.error.message || '');
      } else {
        lines.push('✓ 成功' + (data.totalMs != null ? ' · ' + round(data.totalMs) + ' ms' : ''));
      }
      const stages = [];
      if (data.dnsMs != null) stages.push('DNS ' + round(data.dnsMs) + ' ms');
      if (data.tcpMs != null) stages.push('TCP ' + round(data.tcpMs) + ' ms');
      if (data.tlsMs != null) stages.push('TLS ' + round(data.tlsMs) + ' ms');
      if (data.ttfbMs != null) stages.push('TTFB ' + round(data.ttfbMs) + ' ms');
      if (data.httpStatus != null) stages.push('HTTP ' + data.httpStatus);
      if (stages.length) lines.push(stages.join(' · '));
      if (data.dnsServer) {
        lines.push('服务器 ' + data.dnsServer + (native.transport ? '（' + native.transport + '）' : '') +
          (data.qtype ? ' · ' + data.qtype : ''));
      }
      if (data.rcode != null) lines.push('响应码 ' + data.rcode + (native.truncated ? ' · TCP 重试' : ''));
      if (data.resolvedIp) lines.push('解析结果 ' + data.resolvedIp);
      if (native.records && native.records.length) {
        lines.push('记录 ' + native.records.length + ' 条:');
        native.records.slice(0, 12).forEach(function (record) { lines.push('  ' + record); });
      } else if (data.error == null && data.mode === 'dns') {
        lines.push('没有返回记录');
      }
      if ((native.sent || 0) > 1) {
        lines.push('探测 ' + native.received + '/' + native.sent + ' 次 · 丢包 ' +
          (Number(native.loss || 0) * 100).toFixed(0) + '%' +
          (native.jitterMs != null ? ' · 抖动 ' + round(native.jitterMs) + ' ms' : ''));
        if (native.minMs != null && native.maxMs != null) {
          lines.push('往返 ' + round(native.minMs) + '~' + round(native.maxMs) + ' ms');
        }
      }
      resultBox.textContent = lines.join('\n').trim();
      resultBox.classList.toggle('is-ok', !data.error);
      resultBox.classList.toggle('is-bad', !!data.error);
    }

    ui.$('[data-act="probe"]', root).addEventListener('click', function () {
      const button = this;
      const mode = modeSelect.value;
      const target = targetInput.value.trim();
      if (!target) { ui.toast('请输入目标', 'error'); return; }
      const body = { target: target, mode: mode, timeoutMs: 5000 };
      if (mode === 'dns') {
        body.dnsServer = ui.$('[data-role="probe-dns"]', root).value.trim();
        body.qtype = ui.$('[data-role="probe-qtype"]', root).value;
      }
      button.disabled = true;
      resultBox.classList.remove('is-ok', 'is-bad');
      resultBox.textContent = '探测中…';
      ctx.api.probeDirect(body)
        .then(showProbe)
        .catch(function (error) {
          resultBox.textContent = '✗ 请求失败 · ' + (error.message || error);
          resultBox.classList.add('is-bad');
        })
        .then(function () { button.disabled = false; });
    });

    return root;
  }

  window.ANOVEXViews = window.ANOVEXViews || {};
  window.ANOVEXViews.tools = tools;
})();
