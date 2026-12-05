/* View: 规则 — live rule list from the core with search. */
(function () {
  'use strict';

  const ui = window.ANOVEXUI;
  const icon = window.ANOVEXIcons.svg;

  function rules(ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page';
    let keyword = '';
    let all = [];

    root.innerHTML =
      '<div class="page-toolbar">' +
        '<div class="search">' + icon('search', 16) + '<input class="input" type="search" placeholder="筛选规则或出口" aria-label="筛选规则"></div>' +
        '<button class="btn" data-act="edit" type="button">' + icon('tune', 16) + '编辑规则</button>' +
        '<button class="btn" data-act="reload" type="button">' + icon('refresh', 16) + '刷新</button>' +
      '</div>' +
      '<section class="card" data-role="providers-card" hidden>' +
        '<div class="card-head"><span class="glyph" data-icon="folder"></span><span class="card-title">规则提供者</span>' +
        '<span class="card-end"><span class="chip" data-role="pcount">0</span></span></div>' +
        '<div data-role="providers"></div>' +
      '</section>' +
      '<section class="card is-flush">' +
        '<div class="card-head"><span class="glyph" data-icon="split"></span><span class="card-title">规则</span>' +
        '<span class="card-end"><span class="chip is-primary" data-role="count">0</span></span></div>' +
        '<div class="table-wrap" data-role="table">' + ui.skeletonRows(8) + '</div>' +
      '</section>';

    const tableWrap = ui.$('[data-role="table"]', root);
    const countChip = ui.$('[data-role="count"]', root);

    function render() {
      const data = all.filter(function (rule) {
        if (!keyword) return true;
        return (rule.payload + ' ' + rule.proxy + ' ' + rule.type).toLowerCase().indexOf(keyword) !== -1;
      });
      countChip.textContent = all.length + (keyword ? ' / ' + data.length : '');
      if (!data.length) {
        tableWrap.innerHTML = ui.empty(all.length ? '没有匹配的规则' : '暂无规则(内核停止或未加载配置)', 'split');
        return;
      }
      tableWrap.innerHTML = '<table class="data"><thead><tr><th class="c-type">类型</th><th class="c-rule-main">规则</th><th class="c-out">出口</th></tr></thead><tbody>' +
        data.slice(0, 300).map(function (rule) {
          return '<tr><td class="c-type is-muted">' + ui.esc(rule.type || '-') + '</td>' +
            '<td class="c-rule-main" title="' + ui.esc(rule.payload || '') + '">' + ui.esc(rule.payload || '-') + '</td>' +
            '<td class="c-out"><span class="chip chip-plain">' + ui.esc(rule.proxy || '-') + '</span></td></tr>';
        }).join('') + '</tbody></table>' +
        (data.length > 300 ? '<div class="table-more">仅显示前 300 条,使用搜索缩小范围</div>' : '');
    }

    /* Rules are stored as `[[route.rules]]` tables; the sheet edits them as JSON and the
     * backend re-validates the whole config before writing, so a typo cannot brick startup. */
    function openEditor() {
      api.configSections().then(function (data) {
        const route = (data && data.route) || {};
        const rulesJson = JSON.stringify(route.rules || [], null, 2);
        ui.openSheet('编辑路由规则', '<div class="settings-card">' +
          '<p class="sheet-note">数组顺序即匹配顺序；可用字段：domain / domain_suffix / domain_keyword / domain_regex / ip_cidr / geosite / geoip / process_name / rule_set / inbound / protocol / outbound / action。保存后由内核校验并重载。</p>' +
          '<textarea class="input editor-area" data-role="json" spellcheck="false" rows="18"></textarea>' +
          '<div class="row" style="justify-content:flex-end;gap:8px;margin-top:10px">' +
            '<button class="btn" data-act="cancel" type="button">取消</button>' +
            '<button class="btn is-primary" data-act="submit" type="button">保存并校验</button>' +
          '</div></div>', function (body, close, ctl) {
            const area = ui.$('[data-role="json"]', body);
            area.value = rulesJson;
            ui.$('[data-act="cancel"]', body).addEventListener('click', close);
            ui.$('[data-act="submit"]', body).addEventListener('click', function (event) {
              const button = event.currentTarget;
              let parsed;
              try {
                parsed = JSON.parse(area.value);
              } catch (e) {
                ui.toast('JSON 语法错误：' + e.message, 'error');
                return;
              }
              if (!Array.isArray(parsed)) {
                ui.toast('规则必须是数组', 'error');
                return;
              }
              button.disabled = true;
              button.textContent = '保存中…';
              api.saveConfigSections({ route: { rules: parsed } })
                .then(function (reply) {
                  ctl.markSaved();
                  close();
                  const warnings = (reply && reply.warnings) || [];
                  ui.toast(warnings.length ? ('已保存（' + warnings.join('；') + '）') : '规则已保存，内核正在重载', 'ok');
                  setTimeout(load, 1200);
                })
                .catch(function (error) { ui.toast('保存失败：' + error.message, 'error'); })
                .then(function () {
                  button.disabled = false;
                  button.textContent = '保存并校验';
                });
            });
          });
      }).catch(function (error) { ui.toast('读取规则失败：' + error.message, 'error'); });
    }

    function load() {
      api.rules().then(function (data) {
        all = (data && data.rules) || [];
        render();
      }).catch(function (error) {
        all = [];
        render();
      });
    }

    ui.$('input', root).addEventListener('input', ui.debounce(function (event) {
      keyword = event.target.value.trim().toLowerCase();
      render();
    }, 150));

    ui.$('[data-act="edit"]', root).addEventListener('click', openEditor);
    ui.$('[data-act="reload"]', root).addEventListener('click', function () {
      load();
      ui.toast('规则已刷新');
    });

    // Rule providers (mihomo). sing-box has no such API — the card stays
    // hidden rather than showing fake controls.
    const providersCard = ui.$('[data-role="providers-card"]', root);
    const providersBody = ui.$('[data-role="providers"]', root);
    const pcount = ui.$('[data-role="pcount"]', root);
    function loadProviders() {
      api.ruleProviders().then(function (data) {
        const items = (data && data.providers) || [];
        if (!items.length) { providersCard.hidden = true; return; }
        providersCard.hidden = false;
        pcount.textContent = String(items.length);
        providersBody.innerHTML = items.map(function (item) {
          const remote = item.vehicleType === 'HTTP';
          return '<div class="settings-row"><div class="row-copy">' +
            '<div class="row-title is-file">' + ui.esc(item.name) + '</div>' +
            '<div class="row-desc">' + ui.esc(item.behavior || '-') + ' · ' + ui.esc(item.ruleCount) + ' 条' +
            (item.updatedAt ? ' · ' + ui.esc(item.updatedAt.slice(0, 10)) : '') + '</div></div>' +
            (remote
              ? '<button class="btn" data-pupdate="' + ui.esc(item.name) + '" type="button">' + icon('refresh', 15) + '更新</button>'
              : '<span class="chip chip-plain">本地文件</span>') +
            '</div>';
        }).join('');
        ui.$$('[data-pupdate]', providersBody).forEach(function (button) {
          button.addEventListener('click', function () {
            button.disabled = true;
            api.updateRuleProvider(button.getAttribute('data-pupdate'))
              .then(function () { ui.toast('规则提供者已更新', 'ok'); loadProviders(); load(); })
              .catch(function (error) { ui.toast('更新失败: ' + error.message, 'error'); })
              .then(function () { button.disabled = false; });
          });
        });
      }).catch(function () { providersCard.hidden = true; });
    }

    load();
    loadProviders();
    return root;
  }

  window.ANOVEXViews = window.ANOVEXViews || {};
  window.ANOVEXViews.rules = rules;
})();
