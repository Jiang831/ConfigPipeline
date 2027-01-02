const state = {
  csrf: '',
  prefixOptions: ['自动识别'],
  sources: [],
  published: [],
  logs: [],
  errOnly: false,
  snifferCmd: '',
  publicBaseUrl: '',
};

async function api(url, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (opts.method && opts.method !== 'GET' && state.csrf) {
    headers['X-CSRF-Token'] = state.csrf;
  }
  const res = await fetch(url, Object.assign({}, opts, { headers }));
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) {
    location.href = '/login';
    throw new Error('登录已失效');
  }
  if (!res.ok) {
    throw new Error(data.detail || `请求失败 (${res.status})`);
  }
  return data;
}

function setStatus(text, isErr = false) {
  const el = document.getElementById('run-status');
  el.textContent = text;
  el.className = isErr ? 'small text-danger' : 'small text-secondary';
}

function renderLogs() {
  const box = document.getElementById('log-console');
  const rows = state.errOnly
    ? state.logs.filter((x) => x.level === 'ERROR' || x.level === 'WARN')
    : state.logs;
  box.textContent = rows.map((x) => `${x.ts} [${x.level}] [${x.stage}] ${x.msg}`).join('\n') || '（暂无日志）';
  box.scrollTop = box.scrollHeight;
}

function renderSources() {
  const tbody = document.getElementById('sources-tbody');
  if (!state.sources.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="text-secondary text-center py-3">暂无订阅源，请先上传或扫描收件箱</td></tr>';
    return;
  }
  tbody.innerHTML = '';
  for (const s of state.sources) {
    const tr = document.createElement('tr');
    const optsHtml = state.prefixOptions
      .map((opt) => `<option value="${opt}" ${opt === s.prefix ? 'selected' : ''}>${opt}</option>`)
      .join('');
    const dnsBadge = s.has_private_dns
      ? ' <span class="cp-tip" tabindex="0" data-tip="检测到机场私有 DNS 策略，编译时会自动保留隔离">🔒</span>'
      : '';
    tr.innerHTML = `
      <td><input class="form-check-input src-chk" type="checkbox" data-id="${s.id}" ${s.enabled ? 'checked' : ''} /></td>
      <td class="text-truncate" style="max-width:140px;" title="${s.filename}">${s.filename}${dnsBadge}</td>
      <td><select class="form-select form-select-sm cp-select src-pref" data-id="${s.id}">${optsHtml}</select></td>
      <td class="cp-mono small">${s.node_count}</td>
      <td><button class="btn btn-sm btn-ghost-danger py-0 px-1 src-del" data-id="${s.id}" type="button" title="移除">×</button></td>
    `;
    tbody.appendChild(tr);
  }
  tbody.querySelectorAll('.src-chk').forEach((chk) => {
    chk.addEventListener('change', async () => {
      const data = await api(`/api/sources/${chk.dataset.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: chk.checked }),
      });
      state.sources = data.sources;
    });
  });
  tbody.querySelectorAll('.src-pref').forEach((sel) => {
    sel.addEventListener('change', async () => {
      const data = await api(`/api/sources/${sel.dataset.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prefix: sel.value }),
      });
      state.sources = data.sources;
    });
  });
  tbody.querySelectorAll('.src-del').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const data = await api(`/api/sources/${btn.dataset.id}`, { method: 'DELETE' });
      state.sources = data.sources;
      renderSources();
    });
  });
}

function renderPublished() {
  const wrap = document.getElementById('published-list');
  wrap.innerHTML = '';
  for (const item of state.published) {
    const row = document.createElement('div');
    row.className = 'd-flex align-items-center justify-content-between p-2 cp-subbox';
    const sha = item.exists ? item.sha256.slice(0, 10) : '未发布';
    const badge = item.exists ? '<span class="badge bg-green-lt">在线</span>' : '<span class="badge bg-secondary-lt">空</span>';
    const copyBtn = item.url
      ? `<button class="btn btn-sm btn-outline-secondary py-0 px-2 copy-url" data-url="${item.url}" type="button">复制</button>`
      : '';
    row.innerHTML = `
      <div class="text-truncate me-2">
        <div class="fw-semibold small text-truncate">${item.rel_path}</div>
        <div class="cp-mono small text-secondary">${sha} · ${item.size} B</div>
      </div>
      <div class="d-flex align-items-center gap-1">${badge}${copyBtn}</div>
    `;
    wrap.appendChild(row);
  }
  wrap.querySelectorAll('.copy-url').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await navigator.clipboard.writeText(btn.dataset.url);
      setStatus(`已复制: ${btn.dataset.url}`);
    });
  });
}

function renderCore(core) {
  const pill = document.getElementById('core-pill');
  const topBtn = document.getElementById('btn-top-sync-core');
  const ver = core.active_version || '未知';
  const shortSha = (core.active_sha256 || '').slice(0, 8);
  pill.textContent = `引擎核心 ${shortSha} (${core.source === 'runtime-synced' ? '热同步' : '镜像内置'})`;
  if (core.update_available && core.feed && core.feed.available) {
    topBtn.classList.remove('d-none');
    topBtn.textContent = `发现新版核心 ${core.feed.tag || core.feed.version} · 点击同步`;
  } else {
    topBtn.classList.add('d-none');
  }
  const detail = document.getElementById('core-detail');
  detail.textContent = `版本: ${ver}\n路径: ${core.active_path}\nSHA: ${(core.active_sha256 || '').slice(0, 16)}\n源端: ${core.feed && core.feed.available ? `${core.feed.tag} (${core.feed.version})` : (core.feed?.error || '未配置')}`;
}

function renderPersonalRules(pr) {
  const box = document.getElementById('personal-rules-box');
  const rows = Object.values(pr.providers || {}).map((p) => `${p.file_name}: ${p.exists ? `${p.rule_count}条` : '未初始化'}`);
  box.textContent = rows.join('\n') || '无';
}

function renderSniffer(diff) {
  const box = document.getElementById('sniffer-alert');
  if (!diff || !diff.changed) {
    box.classList.add('d-none');
    state.snifferCmd = '';
    return;
  }
  state.snifferCmd = diff.sync_command || '';
  document.getElementById('sniffer-summary').textContent =
    `gateway.yaml skip-domain 变动（+${diff.added_total} / -${diff.removed_total}），请同步刷新旁路由的 openclash_custom_sniffer.yaml。`;
  box.classList.remove('d-none');
}

function renderRenamePreview(previews) {
  const box = document.getElementById('rename-preview-box');
  const badge = document.getElementById('rename-count-badge');
  if (!previews || !previews.length) {
    box.textContent = '本次未启用名称深度优化，或暂无变更对照。';
    badge.textContent = '';
    return;
  }
  badge.textContent = `展示前 ${previews.length} 条`;
  box.textContent = previews.slice(0, 20).map((x) => `${x.old}  →  ${x.new}`).join('\n');
}

function renderLinks(links) {
  const apply = (id, url) => {
    const a = document.getElementById(id);
    if (!a) return;
    if (url) {
      a.href = url;
      a.classList.remove('d-none');
    } else {
      a.classList.add('d-none');
    }
  };
  apply('link-nq', links?.nodequality_url);
  apply('link-router', links?.router_url);
  apply('link-router-mt', links?.router_mt_url);

  const menu = document.getElementById('router-jump-menu');
  const panel = document.getElementById('router-jump-panel');
  const routers = Array.isArray(links?.routers) ? links.routers : [];
  if (menu && panel) {
    panel.innerHTML = '';
    if (!routers.length) {
      menu.classList.add('d-none');
      menu.open = false;
    } else {
      for (const r of routers) {
        const grp = document.createElement('div');
        grp.className = 'cp-jump-group';
        const title = document.createElement('div');
        title.className = 'cp-jump-group-title';
        title.textContent = `${r.name} (${r.host})`;
        const row = document.createElement('div');
        row.className = 'cp-jump-links';
        for (const [label, href] of [
          ['增强管理', r.mt_openclash_url],
          ['OpenClash', r.openclash_url],
          ['Dashboard', r.dashboard_url],
          ['Zashboard', r.zashboard_url],
          ['MetaCubeXD', r.metacubexd_url],
        ]) {
          if (!href) continue;
          const link = document.createElement('a');
          link.className = 'btn btn-sm btn-outline-secondary py-0 px-2';
          link.href = href;
          link.target = '_blank';
          link.rel = 'noopener';
          link.textContent = label;
          row.appendChild(link);
        }
        grp.appendChild(title);
        grp.appendChild(row);
        panel.appendChild(grp);
      }
      menu.classList.remove('d-none');
    }
  }

  const postBox = document.getElementById('post-publish-links');
  if (postBox) {
    postBox.innerHTML = '';
    const postLinks = [];
    if (links?.nodequality_url) {
      postLinks.push(['前往节点诊断', links.nodequality_url, 'btn-outline-primary']);
    }
    if (routers.length) {
      for (const r of routers) {
        postLinks.push([`${r.name} · 增强管理`, r.mt_openclash_url, 'btn-outline-secondary']);
      }
      postLinks.push([`${routers[0].name} · Dashboard`, routers[0].dashboard_url, 'btn-outline-secondary']);
    }
    if (!postLinks.length) {
      postBox.classList.add('d-none');
    } else {
      postBox.className = 'cp-subbox p-2 d-flex flex-wrap align-items-center gap-2';
      const lbl = document.createElement('span');
      lbl.className = 'small text-secondary';
      lbl.textContent = '发布后直达：';
      postBox.appendChild(lbl);
      for (const [text, href, cls] of postLinks) {
        const a = document.createElement('a');
        a.className = `btn btn-sm ${cls} py-0 px-2`;
        a.href = href;
        a.target = '_blank';
        a.rel = 'noopener';
        a.textContent = text;
        postBox.appendChild(a);
      }
    }
  }
}

function applyPipelineSettingsToForm(ps) {
  if (!ps) return;
  document.getElementById('opt-prefix').checked = !!ps.add_prefix;
  document.getElementById('opt-filter').checked = ps.filter_info_nodes !== false;
  document.getElementById('opt-emoji').checked = ps.emoji_replace !== false;
  document.getElementById('opt-extra-filter').value = (ps.extra_filter_keywords || []).join(', ');

  document.getElementById('opt-rename').checked = !!ps.deep_rename;
  document.getElementById('opt-name-template').value = ps.name_template || '地区优先';
  document.getElementById('opt-dedup-mode').value = ps.dedup_mode || '自动追加序号';
  document.getElementById('opt-region-rec').checked = ps.enable_region_recognition !== false;
  document.getElementById('opt-server-assist').checked = ps.enable_server_assist !== false;
  document.getElementById('opt-keep-proto').checked = ps.keep_protocol_tag !== false;

  const targetSet = new Set(ps.targets || []);
  document.querySelectorAll('.tgt-chk').forEach((chk) => {
    chk.checked = targetSet.size ? targetSet.has(chk.value) : true;
  });
  document.getElementById('opt-ruleset-profile').value = ps.rule_set_profile || 'none';
  document.getElementById('opt-ts-hostname').value = ps.tailscale_hostname || 'cmfa-mihomo';
  document.getElementById('opt-ts-subnets').value = (ps.tailscale_remote_subnets || []).join('\n');
  document.getElementById('opt-ts-authkey').placeholder = ps.has_tailscale_auth_key ? '已配置（留空保持不变）' : 'tskey-auth-...（可选）';
  document.getElementById('opt-api-secret').placeholder = ps.has_api_secret ? '已配置（留空保持不变）' : '管理面板密钥（可选）';
  document.getElementById('opt-nq-url').value = ps.nodequality_url || '';
  document.getElementById('opt-router-url').value = ps.router_url || '';
  document.getElementById('opt-extra-routers').value = ps.extra_routers || '';
}

function collectPipelinePayload() {
  const targets = Array.from(document.querySelectorAll('.tgt-chk:checked')).map((x) => x.value);
  const extraKws = document.getElementById('opt-extra-filter').value
    .split(/[,\n，]+/)
    .map((x) => x.trim())
    .filter(Boolean);
  const subnets = document.getElementById('opt-ts-subnets').value
    .split(/[\n,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

  return {
    add_prefix: document.getElementById('opt-prefix').checked,
    filter_info_nodes: document.getElementById('opt-filter').checked,
    emoji_replace: document.getElementById('opt-emoji').checked,
    extra_filter_keywords: extraKws,
    deep_rename: document.getElementById('opt-rename').checked,
    name_template: document.getElementById('opt-name-template').value,
    dedup_mode: document.getElementById('opt-dedup-mode').value,
    enable_region_recognition: document.getElementById('opt-region-rec').checked,
    enable_server_assist: document.getElementById('opt-server-assist').checked,
    keep_protocol_tag: document.getElementById('opt-keep-proto').checked,
    targets,
    rule_set_profile: document.getElementById('opt-ruleset-profile').value,
    tailscale_hostname: document.getElementById('opt-ts-hostname').value.trim() || 'cmfa-mihomo',
    tailscale_remote_subnets: subnets,
    tailscale_auth_key: document.getElementById('opt-ts-authkey').value.trim(),
    api_secret: document.getElementById('opt-api-secret').value.trim(),
    nodequality_url: document.getElementById('opt-nq-url').value.trim(),
    router_url: document.getElementById('opt-router-url').value.trim(),
    extra_routers: document.getElementById('opt-extra-routers').value.trim(),
  };
}

async function savePipelineSettings() {
  const payload = collectPipelinePayload();
  const res = await api('/api/settings/pipeline', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  document.getElementById('opt-ts-authkey').value = '';
  document.getElementById('opt-api-secret').value = '';
  applyPipelineSettingsToForm(res.pipeline_settings);
  renderLinks(res.links);
  setStatus('已保存流水线自定义参数');
}

async function uploadFiles(fileList) {
  if (!fileList || !fileList.length) return;
  const fd = new FormData();
  for (const f of fileList) fd.append('files', f);
  setStatus('正在上传并解析...');
  try {
    const data = await api('/api/sources/upload', { method: 'POST', body: fd });
    state.sources = data.sources;
    renderSources();
    setStatus(`已载入 ${data.added.length} 份订阅`);
  } catch (err) {
    setStatus(err.message, true);
  }
}

async function runPipeline(dryRun) {
  const payload = collectPipelinePayload();
  setStatus(dryRun ? '正在试跑预览...' : '正在按 4 阶段编译、核心校验并原子发布...');
  try {
    const data = await api('/api/pipeline/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        add_prefix: payload.add_prefix,
        deep_rename: payload.deep_rename,
        targets: payload.targets,
        dry_run: dryRun,
        overrides: payload,
      }),
    });
    state.published = data.published;
    state.logs = data.logs;
    renderPublished();
    renderSniffer(data.sniffer_diff);
    renderRenamePreview(data.sort?.rename_preview || []);
    renderLogs();
    setStatus(dryRun ? `预览通过：共 ${data.sort.node_count} 节点` : `发布成功：共 ${data.sort.node_count} 节点`);
  } catch (err) {
    setStatus(err.message, true);
    await bootstrap();
  }
}

async function bootstrap() {
  const data = await api('/api/bootstrap');
  state.csrf = data.csrf_token;
  state.prefixOptions = data.prefix_options;
  state.sources = data.sources;
  state.published = data.published;
  state.logs = data.logs;
  state.publicBaseUrl = data.public_base_url || '';

  if (data.ui_settings && window.CPThemes) {
    window.CPThemes.applyTheme(data.ui_settings.style, data.ui_settings.skin, true);
  }
  applyPipelineSettingsToForm(data.pipeline_settings);
  renderLinks(data.links);
  document.getElementById('phase2-box').textContent = data.router_phase2?.note || '';

  renderSources();
  renderPublished();
  renderCore(data.core);
  renderPersonalRules(data.personal_rules);
  renderLogs();
}

document.addEventListener('DOMContentLoaded', () => {
  if (window.CPThemes) {
    window.CPThemes.mountPicker(document.getElementById('btn-theme'), async (applied) => {
      if (!state.csrf) return;
      try {
        await api('/api/settings/ui', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(applied),
        });
      } catch (_e) {}
    });
  }

  document.addEventListener('click', (e) => {
    const jm = document.getElementById('router-jump-menu');
    if (jm && jm.open && !jm.contains(e.target)) jm.open = false;
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      const jm = document.getElementById('router-jump-menu');
      if (jm) jm.open = false;
    }
  });

  bootstrap().catch((err) => setStatus(err.message, true));

  const dz = document.getElementById('drop-zone');
  const fi = document.getElementById('file-input');
  fi.addEventListener('change', () => { uploadFiles(fi.files); fi.value = ''; });
  dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragover'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
  dz.addEventListener('drop', (e) => { e.preventDefault(); dz.classList.remove('dragover'); uploadFiles(e.dataTransfer.files); });

  document.getElementById('chk-all-src').addEventListener('change', async (e) => {
    for (const s of state.sources) {
      await api(`/api/sources/${s.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: e.target.checked }),
      });
    }
    await bootstrap();
  });

  document.getElementById('btn-scan-inbox').addEventListener('click', async () => {
    const data = await api('/api/sources/scan-inbox', { method: 'POST' });
    state.sources = data.sources;
    renderSources();
    await bootstrap();
  });

  document.getElementById('btn-clear-sources').addEventListener('click', async () => {
    const data = await api('/api/sources/clear', { method: 'POST' });
    state.sources = data.sources;
    renderSources();
  });

  document.getElementById('btn-save-pipeline').addEventListener('click', () => savePipelineSettings().catch((e) => setStatus(e.message, true)));
  document.getElementById('btn-save-links').addEventListener('click', () => savePipelineSettings().catch((e) => setStatus(e.message, true)));
  document.getElementById('btn-preview').addEventListener('click', () => runPipeline(true));
  document.getElementById('btn-publish').addEventListener('click', () => runPipeline(false));

  document.getElementById('btn-rollback').addEventListener('click', async () => {
    try {
      const data = await api('/api/publish/rollback', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      state.published = data.published;
      state.logs = data.logs;
      renderPublished();
      renderLogs();
      setStatus(`已回退到快照 ${data.result.snapshot_id}`);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  const syncCore = async () => {
    setStatus('正在验签并同步增强核心...');
    try {
      const data = await api('/api/core/sync', { method: 'POST' });
      renderCore(data.core);
      setStatus(`核心状态: ${data.result.status}`);
    } catch (err) {
      setStatus(err.message, true);
    }
  };
  document.getElementById('btn-sync-core').addEventListener('click', syncCore);
  document.getElementById('btn-top-sync-core').addEventListener('click', syncCore);

  document.getElementById('btn-rollback-core').addEventListener('click', async () => {
    try {
      const data = await api('/api/core/rollback', { method: 'POST' });
      renderCore(data.core);
      setStatus('已回退增强核心');
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('btn-copy-sniffer').addEventListener('click', async () => {
    if (!state.snifferCmd) return;
    await navigator.clipboard.writeText(state.snifferCmd);
    setStatus('已复制旁路由 Sniffer 同步命令');
  });

  document.getElementById('btn-copy-log').addEventListener('click', async () => {
    await navigator.clipboard.writeText(document.getElementById('log-console').textContent);
    setStatus('已复制诊断日志');
  });
  document.getElementById('btn-err-only').addEventListener('click', (e) => {
    state.errOnly = !state.errOnly;
    e.target.classList.toggle('btn-primary', state.errOnly);
    e.target.classList.toggle('btn-outline-secondary', !state.errOnly);
    renderLogs();
  });
  document.getElementById('btn-clear-log').addEventListener('click', () => {
    state.logs = [];
    renderLogs();
  });

  document.getElementById('btn-show-qr').addEventListener('click', async () => {
    const res = await fetch('/api/qr/endpoint.yaml');
    if (!res.ok) return;
    document.getElementById('qr-svg-wrap').innerHTML = await res.text();
    document.getElementById('qr-url-text').textContent = `${state.publicBaseUrl.replace(/\/+$/, '')}/endpoint.yaml`;
    document.getElementById('qr-modal').classList.remove('d-none');
  });
  document.getElementById('btn-close-qr').addEventListener('click', () => {
    document.getElementById('qr-modal').classList.add('d-none');
  });

  document.getElementById('btn-change-pwd').addEventListener('click', async () => {
    try {
      await api('/api/auth/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          old_password: document.getElementById('pwd-old').value,
          new_password: document.getElementById('pwd-new').value,
        }),
      });
      document.getElementById('pwd-old').value = '';
      document.getElementById('pwd-new').value = '';
      setStatus('密码已更新');
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('btn-logout').addEventListener('click', async () => {
    await api('/api/auth/logout', { method: 'POST' });
    location.href = '/login';
  });
});
