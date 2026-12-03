/* View: 设置 — networking / core / appearance / service, persisted to
 * config.yaml by the backend so settings survive restarts (and work while
 * the core is stopped). */
(function () {
  'use strict';

  const ui = window.ANOVEXUI;
  const icon = window.ANOVEXIcons.svg;

  function settings(ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page';
    const cfg = ctx.state.config || {};
    const status = ctx.state.status || {};

    /* Generic switches are saved in one batch. Remember the value from
     * before the user's edit so a failed save can roll it back. */
    const switchKeys = ['allowLan', 'ipv6', 'allowInsecure', 'tun', 'dnsEnable'];
    let pendingSwitch = {};
    let serviceBusy = false;
    function paintSaveDirty() {
      const button = ui.$('[data-act="save"]', root);
      if (button) button.classList.toggle('is-dirty', Object.keys(pendingSwitch).length > 0);
    }

    root.innerHTML =
      '<div class="settings-group"><div class="settings-title">网络</div>' +
        '<div class="settings-card">' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">出站模式</div><div class="row-desc">规则 / 全局 / 直连</div></div>' +
            '<select class="select" data-cfg="mode"><option value="rule">规则</option><option value="global">全局</option><option value="direct">直连</option></select></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">透明代理模式</div><div class="row-desc">REDIRECT(兼容) / TPROXY / TUN(三层接管)</div></div>' +
            '<select class="select" data-cfg="proxyMode"><option value="off">关闭</option><option value="redirect">REDIRECT + TPROXY UDP</option><option value="tproxy">TPROXY (TCP+UDP)</option><option value="tun">TUN</option></select></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">IPv6 策略</div><div class="row-desc">proxy 双栈代理 / off 阻断防泄漏 / direct 直连</div></div>' +
            '<select class="select" data-cfg="ipv6Mode"><option value="proxy">proxy</option><option value="off">off</option><option value="direct">direct</option></select></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">QUIC / UDP 443</div><div class="row-desc">proxy 代理 / reject 强制回落 TCP / bypass 直连</div></div>' +
            '<select class="select" data-cfg="quic"><option value="proxy">proxy</option><option value="reject">reject</option><option value="bypass">bypass</option></select></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">混合端口</div><div class="row-desc">HTTP / SOCKS 共用端口</div></div>' +
            '<input class="input input-num" type="number" min="1" max="65535" data-cfg="mixedPort"></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">允许局域网连接</div><div class="row-desc">其它设备可经本机代理</div></div>' +
            '<button class="switch" role="switch" aria-checked="false" aria-label="allowLan" data-cfg="allowLan" type="button"><span class="thumb"></span></button></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">IPv6</div><div class="row-desc">解析并代理 IPv6 流量</div></div>' +
            '<button class="switch" role="switch" aria-checked="false" aria-label="ipv6" data-cfg="ipv6" type="button"><span class="thumb"></span></button></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">允许不安全连接</div><div class="row-desc">跳过出站节点 TLS 证书校验（仅自签或异常证书时开启）</div></div>' +
            '<button class="switch" role="switch" aria-checked="false" aria-label="allowInsecure" data-cfg="allowInsecure" type="button"><span class="thumb"></span></button></div>' +
        '</div></div>' +
      '<div class="settings-group"><div class="settings-title">透明代理(局域网接管)</div>' +
        '<div class="settings-card">' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">接管局域网流量</div>' +
            '<div class="row-desc" data-role="proxy-desc">TCP/UDP/DNS 经内核分流;路由器管理面不受影响</div></div>' +
            '<button class="switch" role="switch" aria-checked="false" aria-label="proxyLan" data-cfg="proxyLan" type="button"><span class="thumb"></span></button></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">当前状态</div><div class="row-desc" data-role="proxy-state">—</div></div>' +
            '<span class="chip" data-role="proxy-chip">—</span></div>' +
        '</div></div>' +
      '<div class="settings-group"><div class="settings-title">DNS(进阶)</div>' +
        '<div class="settings-card">' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">启用 DNS 模块</div><div class="row-desc">关闭后由系统 DNS 解析</div></div>' +
            '<button class="switch" role="switch" aria-checked="false" aria-label="dnsEnable" data-cfg="dnsEnable" type="button"><span class="thumb"></span></button></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">解析增强模式</div><div class="row-desc">fake-ip 快速 / redir-host 真实 / 混合(嗅探)</div></div>' +
            '<select class="select" data-cfg="dnsMode"><option value="fake-ip">fake-ip</option><option value="redir-host">redir-host</option><option value="mixed">混合模式</option></select></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">域名解析服务器</div><div class="row-desc">国内域名使用；每行一个，支持 DoH(https://) / DoT(tls://)</div></div>' +
            '<select class="select" data-cfg="dnsPreset"><option value="">自定义 / 保持</option><option value="ali">阿里 DoH + DoT</option><option value="tencent">腾讯 DoH + DNSPod DoT</option><option value="dnspod">DNSPod DoT</option></select></div>' +
          '<textarea class="input dns-area" data-cfg="dnsNameservers" rows="4" spellcheck="false"></textarea>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">默认 DNS(bootstrap)</div><div class="row-desc">用于解析 DoH/DoT 域名,每行一个</div></div></div>' +
          '<textarea class="input dns-area" data-cfg="dnsDefaults" rows="2" spellcheck="false"></textarea>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">fake-ip 范围</div><div class="row-desc">默认 198.18.0.1/16</div></div>' +
            '<input class="input input-num" type="text" data-cfg="dnsFakeRange"></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">fake-ip 过滤</div><div class="row-desc">不走 fake-ip 的域名,每行一个</div></div></div>' +
          '<textarea class="input dns-area" data-cfg="dnsFilter" rows="3" spellcheck="false"></textarea>' +
        '</div></div>' +
      '<div class="settings-group"><div class="settings-title">内核</div>' +
        '<div class="settings-card">' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">内核类型</div><div class="row-desc">mihomo(Meta) / sing-box 智能内核</div></div>' +
            '<select class="select" data-cfg="coreType"><option value="mihomo">mihomo (Meta)</option><option value="sing-box">sing-box</option></select></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">已安装版本</div><div class="row-desc" data-role="core-version">—</div></div>' +
            '<button class="btn btn-sm" data-act="core-update" type="button">在线更新</button></div>' +
          '<div class="update-progress" data-role="update-progress" hidden>' +
            '<div class="update-bar"><span data-role="update-bar-fill"></span></div>' +
            '<pre class="update-log" data-role="update-log"></pre></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">虚拟网卡(TUN)</div><div class="row-desc">接管全局流量,需内核支持</div></div>' +
            '<button class="switch" role="switch" aria-checked="false" aria-label="tun" data-cfg="tun" type="button"><span class="thumb"></span></button></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">TUN 协议栈</div><div class="row-desc">gvisor 兼容 / system 性能 / mixed 均衡</div></div>' +
            '<select class="select" data-cfg="tunStack"><option value="mixed">mixed</option><option value="gvisor">gvisor</option><option value="system">system</option></select></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">防火墙后端</div><div class="row-desc" data-role="firewall-backend">自动检测</div></div>' +
            '<span class="chip chip-plain" data-role="firewall-chip">—</span></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">日志级别</div><div class="row-desc">影响日志详细程度</div></div>' +
            '<select class="select" data-cfg="logLevel"><option value="debug">debug</option><option value="info">info</option><option value="warning">warning</option><option value="error">error</option></select></div>' +
        '</div></div>' +
      '<div class="settings-group"><div class="settings-title">外观</div>' +
        '<div class="settings-card">' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">主题</div><div class="row-desc">亮色 / 暗色 / 跟随系统</div></div>' +
            '<div class="segmented" data-theme-seg role="group" aria-label="主题">' +
              [['light', '亮色'], ['dark', '暗色'], ['auto', '自动']].map(function (item) {
                return '<button class="segment" type="button" data-theme-mode="' + item[0] + '">' + item[1] + '</button>';
              }).join('') +
            '</div></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">仪表盘卡片</div><div class="row-desc">选择仪表盘上显示的信息块</div></div>' +
            '<button class="btn" data-act="dashcards" type="button">编辑</button></div>' +
        '</div></div>' +
      '<div class="settings-group"><div class="settings-title">服务</div>' +
        '<div class="settings-card">' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">运行状态</div><div class="row-desc" data-role="state">—</div></div>' +
            '<button class="btn" data-act="toggle" type="button">—</button></div>' +
          '<div class="settings-row"><div class="row-copy"><div class="row-title">重启内核</div><div class="row-desc">保留配置,重建连接</div></div>' +
            '<button class="btn" data-act="restart" type="button">重启</button></div>' +
        '</div></div>' +
      '<div class="page-toolbar" style="justify-content:flex-end"><button class="btn is-primary" data-act="save" type="button">' + icon('check', 16) + '保存设置</button></div>';

    const controls = {
      mode: ui.$('[data-cfg="mode"]', root),
      proxyMode: ui.$('[data-cfg="proxyMode"]', root),
      ipv6Mode: ui.$('[data-cfg="ipv6Mode"]', root),
      quic: ui.$('[data-cfg="quic"]', root),
      mixedPort: ui.$('[data-cfg="mixedPort"]', root),
      logLevel: ui.$('[data-cfg="logLevel"]', root),
      allowLan: ui.$('[data-cfg="allowLan"]', root),
      ipv6: ui.$('[data-cfg="ipv6"]', root),
      allowInsecure: ui.$('[data-cfg="allowInsecure"]', root),
      tun: ui.$('[data-cfg="tun"]', root),
      dnsEnable: ui.$('[data-cfg="dnsEnable"]', root),
      dnsMode: ui.$('[data-cfg="dnsMode"]', root),
      dnsPreset: ui.$('[data-cfg="dnsPreset"]', root),
      dnsNameservers: ui.$('[data-cfg="dnsNameservers"]', root),
      dnsDefaults: ui.$('[data-cfg="dnsDefaults"]', root),
      dnsFakeRange: ui.$('[data-cfg="dnsFakeRange"]', root),
      dnsFilter: ui.$('[data-cfg="dnsFilter"]', root),
      proxyLan: ui.$('[data-cfg="proxyLan"]', root),
      coreType: ui.$('[data-cfg="coreType"]', root),
      tunStack: ui.$('[data-cfg="tunStack"]', root)
    };

    /* Vendor presets are just textarea prefill; the exact servers are
     * persisted in anovex.dns UCI by the backend, so subscription updates
     * cannot overwrite them. */
    const DNS_PRESETS = {
      ali: [
        'https://223.5.5.5/dns-query',
        'https://dns.alidns.com/dns-query',
        'tls://dns.alidns.com'
      ],
      tencent: [
        'https://doh.pub/dns-query',
        'https://1.12.12.12/dns-query',
        'tls://dot.pub'
      ],
      dnspod: [
        'https://doh.pub/dns-query',
        'tls://dot.pub'
      ]
    };

    /* Installed cores come from the same-origin REST bridge (binary probe +
     * UCI), so the row never shows a hard-coded version. */
    function fillCoreInfo() {
      const node = ui.$('[data-role="core-version"]', root);
      if (!node) return;
      ctx.api.coreInfo().then(function (info) {
        const parts = [];
        parts.push(info.mihomo_installed ? (info.mihomo_version || 'mihomo 已安装') : 'mihomo 未安装');
        parts.push(info.singbox_installed ? (info.singbox_version || 'sing-box 已安装') : 'sing-box 未安装');
        node.textContent = parts.join(' · ') + ' · 运行中: ' + (info.active || 'mihomo');
        const select = controls.coreType;
        if (select) {
          ui.$$('option', select).forEach(function (opt) {
            const installed = opt.value === 'sing-box' ? info.singbox_installed : info.mihomo_installed;
            opt.textContent = (opt.value === 'sing-box' ? 'sing-box' : 'mihomo (Meta)') + (installed ? '' : '（未安装）');
          });
        }
      }).catch(function () { node.textContent = '读取失败'; });
    }

    function fill() {
      const cfgNow = ctx.state.config || {};
      const statusNow = ctx.state.status || {};
      const dns = statusNow.dns || {};
      controls.mode.value = cfgNow.mode || statusNow.mode || 'rule';
      controls.proxyMode.value = statusNow.proxyMode || cfgNow.proxyMode || 'redirect';
      controls.ipv6Mode.value = statusNow.ipv6Mode || cfgNow.ipv6Mode || 'proxy';
      controls.quic.value = statusNow.quic || cfgNow.quic || 'proxy';
      controls.mixedPort.value = cfgNow.mixedPort || statusNow.mixedPort || 7892;
      controls.logLevel.value = cfgNow.logLevel || statusNow.logLevel || 'info';
      switchKeys.forEach(function (key) {
        if (Object.prototype.hasOwnProperty.call(pendingSwitch, key)) return;
        if (key === 'dnsEnable') { ui.setSwitch(controls[key], dns.enable !== false); return; }
        const value = cfgNow[key] != null ? cfgNow[key] : statusNow[key];
        ui.setSwitch(controls[key], !!value);
      });
      controls.dnsMode.value = cfgNow.dnsMode || dns['enhanced-mode'] || 'fake-ip';
      controls.dnsNameservers.value = (dns.nameserver || []).join('\n');
      controls.dnsDefaults.value = (dns['default-nameserver'] || []).join('\n');
      controls.dnsFakeRange.value = dns['fake-ip-range'] || '198.18.0.1/16';
      controls.dnsFilter.value = (dns['fake-ip-filter'] || []).join('\n');
      controls.coreType.value = cfgNow.coreType || statusNow.coreType || 'mihomo';
      controls.tunStack.value = cfgNow.tunStack || statusNow.tunStack || 'mixed';
      const core = ui.$('[data-role="core-version"]', root);
      if (core) core.textContent = statusNow.coreVersion || '—';
      const fw = statusNow.firewallBackend || cfgNow.firewallBackend;
      const fwChip = ui.$('[data-role="firewall-chip"]', root);
      if (fwChip) fwChip.textContent = fw ? fw.toUpperCase() : '—';
      const fwDesc = ui.$('[data-role="firewall-backend"]', root);
      if (fwDesc) fwDesc.textContent = fw === 'iptables'
        ? 'iptables (TPROXY/REDIRECT)' : 'nftables (fw4) · 兼容 iptables';
      const running = !!statusNow.running;
      const stateNode = ui.$('[data-role="state"]', root);
      if (stateNode) stateNode.textContent = running ? '运行中' : '已停止(设置仍可保存)';
      const toggle = ui.$('[data-act="toggle"]', root);
      if (toggle) {
        toggle.textContent = running ? '停止' : '启动';
        toggle.classList.toggle('is-danger', running);
      }
    }

    /* The transparent-proxy switch is driven by the real proxy-status
     * endpoint, so a page reload reflects the actual nft state (the switch
     * used to always start off even when takeover was active). */
    function fillProxy() {
      if (!ctx.api.proxyStatus) return;
      ctx.api.proxyStatus().then(function (data) {
        const on = !!(data && (data.enabled || data.rulesActive));
        if (data && data.proxyMode) controls.proxyMode.value = data.proxyMode;
        ui.setSwitch(controls.proxyLan, on);
        const stateNode = ui.$('[data-role="proxy-state"]', root);
        if (stateNode) stateNode.textContent = on ? '已接管局域网 TCP/UDP/DNS' : '未接管,管理面不受影响';
        const chip = ui.$('[data-role="proxy-chip"]', root);
        if (chip) {
          chip.textContent = on ? '已开启' : '已关闭';
          chip.className = 'chip ' + (on ? 'is-ok' : '');
        }
        const desc = ui.$('[data-role="proxy-desc"]', root);
        if (desc && data) {
          desc.textContent = '接口 ' + (data.lanInterface || 'br-lan') +
            ' · REDIR ' + (data.redirPort || 7893) +
            ' · TPROXY ' + (data.tproxyPort || 7894) +
            ' · DNS ' + (data.dnsPort || 1053);
          // Inbound ports come from the read-only system-proxy contract so
          // the row shows what clients actually dial, not a guess.
          ctx.api.systemProxy().then(function (sp) {
            if (sp) desc.textContent += ' · 混合 ' + (sp.mixed_port || 7892) + ' · 控制 ' + (sp.clash_api_port || 9097);
          }).catch(function () { /* keep the firewall ports */ });
        }
      }).catch(function () { /* backend not available: leave switch untouched */ });
    }

    /* Lifecycle calls answer 202 {taskId}; wait for the task result so the
     * toast reflects the real outcome, not just that the request was queued. */
    function settleTask(reply) {
      if (reply && reply.taskId && ctx.comm) {
        return ctx.comm.waitTask(reply.taskId).then(function (task) {
          if (task && task.state === 'failed') throw new Error(task.error || '任务失败');
          return task || reply;
        });
      }
      return reply;
    }

    api.config().then(function (data) { ctx.state.config = data; fill(); }).catch(function () { fill(); });
    fill();
    fillProxy();
    fillCoreInfo();

    switchKeys.forEach(function (key) {
      controls[key].addEventListener('click', function () {
        if (controls[key].dataset.busy === '1') return;
        if (!Object.prototype.hasOwnProperty.call(pendingSwitch, key)) {
          pendingSwitch[key] = ui.isSwitchOn(controls[key]);
        }
        ui.setSwitch(controls[key], !ui.isSwitchOn(controls[key]));
        paintSaveDirty();
      });
    });

    controls.dnsPreset.addEventListener('change', function () {
      const preset = DNS_PRESETS[controls.dnsPreset.value];
      if (preset) controls.dnsNameservers.value = preset.join('\n');
    });

    controls.proxyMode.addEventListener('change', function () {
      const mode = controls.proxyMode.value;
      controls.proxyMode.disabled = true;
      ctx.api.setProxyMode(mode)
        .then(function () {
          ui.toast('透明代理模式已切换', 'ok');
          return fillProxy();
        })
        .catch(function (error) { ui.toast('切换失败: ' + error.message, 'error'); })
        .then(function () {
          controls.proxyMode.disabled = false;
        });
    });

    controls.proxyLan.addEventListener('click', function () {
      const sw = controls.proxyLan;
      if (sw.dataset.busy === '1') return;
      sw.dataset.busy = '1';
      const on = ui.isSwitchOn(sw);
      const action = on ? 'stop' : 'start';
      ui.setSwitch(sw, !on);
      ctx.api.proxyToggle(action)
        .then(function () {
          ui.toast(action === 'start' ? '局域网接管已开启' : '局域网接管已关闭', 'ok');
          return fillProxy();
        })
        .catch(function (error) {
          ui.setSwitch(sw, on);
          ui.toast((action === 'start' ? '开启失败: ' : '关闭失败: ') + error.message, 'error');
        })
        .then(function () { sw.dataset.busy = ''; });
    });
    /* Core switch changes the running kernel (requires the binary installed).
     * It is a dedicated action, not part of the generic "save settings". */
    controls.coreType.addEventListener('change', function () {
      const next = controls.coreType.value;
      const prev = (ctx.state.config && ctx.state.config.coreType) || status.coreType || 'mihomo';
      if (next === prev) return;
      /* Restore immediately: cancelling (or dismissing) the bubble leaves the
       * select on the running kernel; only a confirmed switch proceeds. */
      controls.coreType.value = prev;
      const label = function (value) { return value === 'sing-box' ? 'sing-box' : 'mihomo'; };
      ui.confirmSheet('切换内核',
        '确定从 ' + label(prev) + ' 切换到 ' + label(next) + ' 吗？内核将重启并建立新连接。',
        function () {
          controls.coreType.disabled = true;
          ctx.api.coreSwitch(next)
            .then(function () {
              ctx.state.status = ctx.state.status || {};
              ctx.state.status.coreType = next;
              // Clear the stale version; refreshStatus() below repopulates the
              // real one from the core, never a hard-coded wrong version.
              ctx.state.status.coreVersion = '';
              ctx.state.config = ctx.state.config || {};
              ctx.state.config.coreType = next;
              ui.toast('已切换到 ' + label(next) + ' 内核', 'ok');
              fill();
              fillCoreInfo();
              return ctx.refreshStatus();
            })
            .catch(function (error) {
              controls.coreType.value = prev;
              ui.toast('切换失败: ' + error.message, 'error');
            })
            .then(function () { controls.coreType.disabled = false; });
        }, false, controls.coreType);
    });

    /* Online core update: start the backend updater and poll its state,
     * showing the live log + progress until it reaches done/failed. */
    const updateBtn = ui.$('[data-act="core-update"]', root);
    if (updateBtn) updateBtn.addEventListener('click', function () {
      const core = controls.coreType.value;
      updateBtn.disabled = true;
      const progress = ui.$('[data-role="update-progress"]', root);
      const bar = ui.$('[data-role="update-bar-fill"]', root);
      const log = ui.$('[data-role="update-log"]', root);
      progress.hidden = false;
      if (bar) bar.style.width = '15%';
      if (log) log.textContent = '正在连接更新源…';
      ctx.api.coreUpdate(core)
        .then(function () {
          ui.toast('开始更新 ' + (core === 'sing-box' ? 'sing-box' : 'mihomo') + ' 内核', 'ok');
          return new Promise(function (resolve) {
            let settled = false;
            function finish(info) {
              if (settled) return;
              settled = true;
              ui.stop('core-update-poll');
              resolve(info);
            }
            ui.every('core-update-poll', function () {
              ctx.api.coreUpdateStatus().then(function (info) {
                if (log && info.log) log.textContent = info.log;
                if (bar) bar.style.width = info.state === 'done' ? '100%' : '55%';
                if (info.state === 'done' || info.state === 'failed') finish(info);
              }).catch(function () {});
            }, 1500);
            // Safety net: never leave the button disabled if polling is torn
            // down by navigation before the backend reports completion.
            window.setTimeout(function () { finish({ state: 'failed', log: '更新状态轮询超时' }); }, 120000);
          });
        })
        .then(function (info) {
          if (info.state === 'done') {
            ui.toast('内核更新完成', 'ok');
            return ctx.refreshStatus().then(fill);
          }
          ui.toast('内核更新失败,请查看日志', 'error');
        })
        .catch(function (error) { ui.toast('更新失败: ' + error.message, 'error'); })
        .then(function () { updateBtn.disabled = false; });
    });

    /* 3-state theme: the segmented control reflects the *preference*
     * (light/dark/auto), not the resolved palette, and stays in sync when the
     * header or rail button changes it. */
    const segTheme = ui.$('[data-theme-seg]', root);
    const paintThemeSeg = function (pref) {
      ui.$$('.segment', segTheme).forEach(function (btn) {
        btn.classList.toggle('is-active', btn.getAttribute('data-theme-mode') === pref);
      });
    };
    paintThemeSeg(ctx.themePref ? ctx.themePref() : 'light');
    if (segTheme) {
      segTheme.addEventListener('click', function (event) {
        const btn = event.target.closest('.segment');
        if (!btn) return;
        paintThemeSeg(btn.getAttribute('data-theme-mode'));
        ctx.setTheme(btn.getAttribute('data-theme-mode'));
      });
    }
    const onThemeChange = function (event) { paintThemeSeg(event.detail); };
    document.addEventListener('anovex:theme', onThemeChange);
    ctx.onTeardown(function () { document.removeEventListener('anovex:theme', onThemeChange); });

    ui.$('[data-act="dashcards"]', root).addEventListener('click', function () {
      if (ctx.openLayoutEditor) ctx.openLayoutEditor();
    });

    const toggleBtn = ui.$('[data-act="toggle"]', root);
    toggleBtn.addEventListener('click', function () {
      if (serviceBusy) return;
      serviceBusy = true;
      toggleBtn.disabled = true;
      toggleBtn.classList.add('is-busy');
      toggleBtn.setAttribute('aria-busy', 'true');
      toggleBtn.textContent = '处理中…';
      const running = !!(ctx.state.status && ctx.state.status.running);
      ctx.api.service(running ? 'stop' : 'start')
        .then(settleTask)
        .then(function () { ui.toast(running ? '内核已停止' : '内核已启动', 'ok'); return ctx.refreshStatus(); })
        .catch(function (error) { ui.toast('操作失败: ' + error.message, 'error'); })
        .then(function () {
          serviceBusy = false;
          toggleBtn.disabled = false;
          toggleBtn.classList.remove('is-busy');
          toggleBtn.removeAttribute('aria-busy');
          fill();
        });
    });

    const restartBtn = ui.$('[data-act="restart"]', root);
    restartBtn.addEventListener('click', function () {
      if (serviceBusy) return;
      serviceBusy = true;
      const original = restartBtn.textContent;
      restartBtn.disabled = true;
      restartBtn.classList.add('is-busy');
      restartBtn.setAttribute('aria-busy', 'true');
      restartBtn.textContent = '重启中…';
      ctx.api.service('restart')
        .then(settleTask)
        .then(function () { ui.toast('内核已重启', 'ok'); return ctx.refreshStatus(); })
        .catch(function (error) { ui.toast('重启失败: ' + error.message, 'error'); })
        .then(function () {
          serviceBusy = false;
          restartBtn.disabled = false;
          restartBtn.classList.remove('is-busy');
          restartBtn.removeAttribute('aria-busy');
          restartBtn.textContent = original;
        });
    });

    ui.$('[data-act="save"]', root).addEventListener('click', function (event) {
      const button = event.currentTarget;
      if (button.disabled) return;
      /* The input carries min/max, but a typed or pasted value can still
       * bypass them; validate before sending anything to the backend. */
      const port = Number(controls.mixedPort.value);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        ui.toast('混合端口需在 1-65535 之间', 'error');
        controls.mixedPort.focus();
        return;
      }
      button.disabled = true;
      button.classList.add('is-busy');
      button.setAttribute('aria-busy', 'true');
      button.textContent = '保存中…';
      switchKeys.forEach(function (key) { controls[key].disabled = true; });
      const patch = {
        mode: controls.mode.value,
        mixedPort: port,
        logLevel: controls.logLevel.value,
        allowLan: ui.isSwitchOn(controls.allowLan),
        ipv6: ui.isSwitchOn(controls.ipv6),
        allowInsecure: ui.isSwitchOn(controls.allowInsecure),
        ipv6Mode: controls.ipv6Mode.value,
        quic: controls.quic.value,
        tun: ui.isSwitchOn(controls.tun),
        tunStack: controls.tunStack.value,
        dns: {
          enable: ui.isSwitchOn(controls.dnsEnable),
          'enhanced-mode': controls.dnsMode.value,
          nameserver: (controls.dnsNameservers.value || '').split('\n')
            .map(function (s) { return s.trim(); }).filter(Boolean),
          'default-nameserver': (controls.dnsDefaults.value || '').split('\n')
            .map(function (s) { return s.trim(); }).filter(Boolean),
          'fake-ip-range': controls.dnsFakeRange.value.trim() || '198.18.0.1/16',
          'fake-ip-filter': (controls.dnsFilter.value || '').split('\n')
            .map(function (s) { return s.trim(); }).filter(Boolean)
        }
      };
      ctx.api.saveConfig(patch)
        .then(function (reply) {
          ctx.state.config = patch;
          pendingSwitch = {};
          const warnings = (reply && reply.warnings) || [];
          if (warnings.length) {
            ui.toast('设置已保存,但以下项被忽略: ' + warnings.join('；'));
          } else if (reply && reply.restarting) {
            ui.toast('设置已保存,内核正在重启…', 'ok');
          } else if (reply && reply.restartRequired) {
            ui.toast('设置已保存,需重启内核后生效', 'ok');
          } else {
            ui.toast('设置已保存', 'ok');
          }
          return ctx.refreshStatus().catch(function () {});
        })
        .catch(function (error) {
          /* Roll back only the switches the user changed in this batch. */
          Object.keys(pendingSwitch).forEach(function (key) {
            ui.setSwitch(controls[key], pendingSwitch[key]);
          });
          pendingSwitch = {};
          ui.toast('保存失败: ' + error.message, 'error');
        })
        .then(function () {
          button.disabled = false;
          button.classList.remove('is-busy');
          button.removeAttribute('aria-busy');
          button.innerHTML = icon('check', 16) + '保存设置';
          switchKeys.forEach(function (key) { controls[key].disabled = false; });
          paintSaveDirty();
        });
    });

    return root;
  }

  window.ANOVEXViews = window.ANOVEXViews || {};
  window.ANOVEXViews.settings = settings;
})();
