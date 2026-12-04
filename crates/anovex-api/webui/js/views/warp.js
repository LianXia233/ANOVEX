/* View: Cloudflare WARP — register/rotate a device, pick an edge endpoint and
 * generate an ANOVEX [[outbounds]] block. All state comes from /warp/* API. */
(function () {
  'use strict';

  const ui = window.ANOVEXUI;

  function esc(text) {
    return String(text == null ? '' : text)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function setMessage(node, text, isError) {
    node.textContent = text || '';
    node.className = isError ? 'row-desc is-error' : 'row-desc';
  }

  window.ANOVEXViews.warp = function (ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page';
    root.innerHTML =
      '<section class="card"><div class="card-head"><span class="glyph" data-icon="proxies"></span>' +
        '<span class="card-title">Cloudflare WARP</span></div>' +
        '<div class="kv"><span class="k">状态</span><span class="v" data-role="status">加载中…</span></div>' +
        '<div class="kv"><span class="k">注册接口</span><span class="v" data-role="reg-api">—</span></div>' +
        '<div class="kv"><span class="k">数据面</span><span class="v" data-role="plane">—</span></div>' +
        '<div class="kv"><span class="k">账号</span><span class="v" data-role="account">—</span></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">注册新设备</div>' +
          '<div class="row-desc">生成 X25519 密钥对并向 Cloudflare 注册；私钥不会离开本机</div></div>' +
          '<button class="btn is-primary" data-act="register" type="button">注册</button></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">轮换密钥</div>' +
          '<div class="row-desc">保留账号 id/token，仅替换 WireGuard 密钥对</div></div>' +
          '<button class="btn" data-act="rotate" type="button">轮换</button></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">保存路径</div>' +
          '<div class="row-desc">注册结果以 0600 权限写入该文件；留空则只保存在内存</div></div>' +
          '<input class="input" data-role="save-path" placeholder="warpscout-account.json" style="max-width:260px"></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">从文件加载账号</div></div>' +
          '<span class="col" style="gap:6px;align-items:flex-end">' +
            '<input class="input" data-role="load-path" placeholder="/etc/anovex/warp-account.json" style="max-width:260px">' +
            '<button class="btn" data-act="load" type="button">加载</button></span></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title" data-role="message"></div></div></div>' +
      '</section>' +

      '<section class="card"><div class="card-head"><span class="glyph" data-icon="dns"></span>' +
        '<span class="card-title">端点</span></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">地址族与数量</div>' +
          '<div class="row-desc">选择扫描 IPv4 或 IPv6 边缘节点数量</div></div>' +
          '<span class="col" style="gap:6px;align-items:flex-end">' +
            '<select class="input" data-role="family" style="max-width:130px">' +
              '<option value="0">IPv4</option><option value="1">IPv6</option></select>' +
            '<input class="input" data-role="limit" type="number" min="1" max="512" value="64" style="max-width:90px">' +
            '<button class="btn" data-act="endpoints" type="button">刷新</button></span></div>' +
        '<div class="settings-row"><label class="row-copy" for="warp-endpoint"><span class="row-title">WARP 端点</span>' +
          '<span class="row-desc">选择一个 Cloudflare 边缘节点；同一账号可用于所有端点</span></label>' +
          '<select class="input" id="warp-endpoint" data-role="endpoint" style="max-width:280px"></select></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title" data-role="endpoint-count">—</div></div></div>' +
      '</section>' +

      '<section class="card"><div class="card-head"><span class="glyph" data-icon="mixin"></span>' +
        '<span class="card-title">生成配置</span></div>' +
        '<div class="settings-row"><label class="row-copy" for="warp-tag"><span class="row-title">出站标签</span></label>' +
          '<input class="input" id="warp-tag" data-role="tag" value="warp" style="max-width:180px"></div>' +
        '<div class="settings-row"><label class="row-copy" for="warp-mtu"><span class="row-title">MTU</span></label>' +
          '<input class="input" id="warp-mtu" data-role="mtu" type="number" min="576" max="1500" value="1280" style="max-width:120px"></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">账号密钥</div>' +
          '<div class="row-desc">默认隐藏 token 与私钥；展开后可直接粘贴已有账号 JSON</div></div>' +
          '<button class="btn" data-act="toggle-keys" type="button">显示密钥</button></div>' +
        '<textarea class="input code-area" data-role="account-json" rows="5" readonly></textarea>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">配置片段</div>' +
          '<div class="row-desc" data-role="config-msg">注册账号并选择端点后点击生成</div></div>' +
          '<button class="btn is-primary" data-act="generate" type="button">生成</button></div>' +
        '<textarea class="input code-area" data-role="toml" rows="8" readonly></textarea>' +
        '<div class="settings-row"><div class="row-copy"></div>' +
          '<span class="col" style="gap:6px">' +
            '<button class="btn" data-act="copy" type="button">复制</button>' +
            '<button class="btn" data-act="download" type="button">下载 TOML</button></span></div>' +
      '</section>';

    window.ANOVEXIcons.mount(root);

    const $ = function (selector) { return ui.$(selector, root); };
    const statusNode = $('[data-role="status"]');
    const regNode = $('[data-role="reg-api"]');
    const planeNode = $('[data-role="plane"]');
    const accountNode = $('[data-role="account"]');
    const messageNode = $('[data-role="message"]');
    const endpointSelect = $('[data-role="endpoint"]');
    const endpointCount = $('[data-role="endpoint-count"]');
    const accountJson = $('[data-role="account-json"]');
    const tomlNode = $('[data-role="toml"]');
    const configMsg = $('[data-role="config-msg"]');

    let account = null;
    let showKeys = false;
    let endpoints = [];

    function paintAccount() {
      if (!account) {
        accountNode.textContent = '尚未注册';
        accountJson.value = '';
        return;
      }
      accountNode.textContent = (account.id || 'device') + (account.ipv4 ? ' · ' + account.ipv4 : '');
      accountJson.value = showKeys
        ? JSON.stringify(account, null, 2)
        : JSON.stringify({
            id: account.id,
            private_key: '•••• hidden',
            token: '•••• hidden',
            peer_public_key: account.peer_public_key,
            ipv4: account.ipv4,
            ipv6: account.ipv6
          }, null, 2);
    }

    function paintEndpoints() {
      const previous = endpointSelect.value;
      endpointSelect.innerHTML = endpoints.map(function (endpoint, index) {
        const value = String(index);
        return '<option value="' + value + '">' + esc(endpoint.host + ':' + endpoint.port) +
          ' (' + esc(endpoint.network || 'ipv4') + ')</option>';
      }).join('');
      if (previous && Number(previous) < endpoints.length) endpointSelect.value = previous;
      endpointCount.textContent = endpoints.length ? endpoints.length + ' 个候选端点' : '没有候选端点';
    }

    function refreshStatus() {
      return api.warpStatus().then(function (info) {
        if (!info || info.supported === false) {
          statusNode.textContent = '当前内核不支持 WARP';
          return;
        }
        statusNode.textContent = '已支持';
        regNode.textContent = info.registration_api || '—';
        planeNode.textContent = info.data_plane || 'wireguard';
        if (info.account && !account) {
          account = info.account;
          paintAccount();
        }
      }).catch(function (error) {
        statusNode.textContent = '状态读取失败';
        setMessage(messageNode, error.message || String(error), true);
      });
    }

    function refreshEndpoints() {
      const ipv6 = $('[data-role="family"]').value === '1';
      const limit = Number($('[data-role="limit"]').value) || 64;
      return api.warpEndpoints(ipv6, limit).then(function (result) {
        endpoints = (result && result.endpoints) || [];
        paintEndpoints();
      }).catch(function (error) {
        setMessage(endpointCount, error.message || String(error), true);
      });
    }

    function saveAccount(result) {
      if (!result || !result.account) {
        setMessage(messageNode, '注册返回数据不完整', true);
        return;
      }
      account = result.account;
      paintAccount();
      setMessage(messageNode, '账号已就绪；选择端点后生成配置', false);
      tomlNode.value = '';
    }

    ui.$$('[data-act]', root).forEach(function (button) {
      button.addEventListener('click', function () {
        const act = button.getAttribute('data-act');
        if (act === 'register' || act === 'rotate') {
          setMessage(messageNode, act === 'register' ? '正在注册…' : '正在轮换密钥…', false);
          const body = {
            proxy: '',
            save_path: $('[data-role="save-path"]').value.trim()
          };
          if (act === 'rotate' && account) body.account = account;
          api.warpAccount(body).then(saveAccount).catch(function (error) {
            setMessage(messageNode, error.message || String(error), true);
          });
        } else if (act === 'load') {
          const path = $('[data-role="load-path"]').value.trim();
          if (!path) {
            setMessage(messageNode, '请填写账号文件路径', true);
            return;
          }
          api.warpAccountLoad(path).then(saveAccount).catch(function (error) {
            setMessage(messageNode, error.message || String(error), true);
          });
        } else if (act === 'endpoints') {
          refreshEndpoints();
        } else if (act === 'toggle-keys') {
          showKeys = !showKeys;
          button.textContent = showKeys ? '隐藏密钥' : '显示密钥';
          accountJson.readOnly = !showKeys;
          paintAccount();
        } else if (act === 'generate') {
          if (!account) {
            setMessage(configMsg, '请先注册或加载 WARP 账号', true);
            return;
          }
          const endpoint = endpoints[Number(endpointSelect.value)];
          if (!endpoint) {
            setMessage(configMsg, '请先刷新并选择端点', true);
            return;
          }
          let payload;
          try {
            payload = showKeys && accountJson.value.trim()
              ? JSON.parse(accountJson.value)
              : account;
          } catch (error) {
            setMessage(configMsg, '账号 JSON 格式错误', true);
            return;
          }
          api.warpConfig({
            account: payload,
            endpoint: endpoint,
            tag: $('[data-role="tag"]').value.trim() || 'warp',
            mtu: Number($('[data-role="mtu"]').value) || 1280
          }).then(function (result) {
            tomlNode.value = (result && result.toml) || '';
            setMessage(configMsg, '已生成 [[outbounds]] 配置片段', false);
          }).catch(function (error) {
            setMessage(configMsg, error.message || String(error), true);
          });
        } else if (act === 'copy') {
          if (!tomlNode.value) return;
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(tomlNode.value).then(function () {
              setMessage(configMsg, '已复制到剪贴板', false);
            });
          } else {
            tomlNode.select();
            document.execCommand('copy');
            setMessage(configMsg, '已复制到剪贴板', false);
          }
        } else if (act === 'download') {
          if (!tomlNode.value) return;
          const blob = new Blob([tomlNode.value], { type: 'text/plain;charset=utf-8' });
          const link = document.createElement('a');
          link.href = URL.createObjectURL(blob);
          link.download = ($('[data-role="tag"]').value.trim() || 'warp') + '.toml';
          link.click();
          window.setTimeout(function () { URL.revokeObjectURL(link.href); }, 1000);
        }
      });
    });

    accountJson.addEventListener('input', function () {
      if (!showKeys) return;
      try {
        account = JSON.parse(accountJson.value);
        setMessage(messageNode, '账号 JSON 已更新', false);
      } catch (error) {
        setMessage(messageNode, '账号 JSON 格式错误', true);
      }
    });

    refreshStatus();
    refreshEndpoints();
    return root;
  };
})();
