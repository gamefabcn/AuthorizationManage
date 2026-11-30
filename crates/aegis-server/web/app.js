(() => {
  const TOKEN_KEY = 'aegis_admin_token';

  const state = {
    token: sessionStorage.getItem(TOKEN_KEY) || '',
    health: null,
    licenses: [],
    crl: null,
    selectedLicenseId: null,
    lastIssued: null,
  };

  const $ = (id) => document.getElementById(id);

  function toast(message, isError = false) {
    const el = document.createElement('div');
    el.className = `toast${isError ? ' error' : ''}`;
    el.textContent = message;
    $('toast-container').appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  function formatTime(unix) {
    if (!unix) return '永久有效';
    return new Date(unix * 1000).toLocaleString('zh-CN', { hour12: false });
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function downloadFile(filename, content) {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function copyText(text, label = '已复制到剪贴板') {
    try {
      await navigator.clipboard.writeText(text);
      toast(label);
    } catch {
      toast('剪贴板写入失败，请手动选择复制', true);
    }
  }

  async function apiFetch(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (options.admin) {
      headers['Authorization'] = `Bearer ${state.token}`;
    }
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const resp = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { message: text };
    }
    if (!resp.ok) {
      const err = new Error(data?.message || `HTTP ${resp.status}`);
      err.status = resp.status;
      err.code = data?.error || 'HTTP_ERROR';
      err.data = data;
      throw err;
    }
    return data;
  }

  async function refreshHealth() {
    try {
      const h = await apiFetch('/health');
      state.health = h;
      $('server-status-dot').classList.remove('offline');
      $('server-status-text').textContent = `在线 · CRL #${h.crl_sequence}`;
      $('metric-crl-seq').textContent = `#${h.crl_sequence}`;
      $('metric-pubkey-short').textContent = `PubKey: ${h.public_key_base64.slice(0, 16)}…`;
    } catch {
      $('server-status-dot').classList.add('offline');
      $('server-status-text').textContent = '连接断开';
    }
  }

  function showAuthGate() {
    $('auth-gate').classList.remove('hidden');
    $('console-shell').classList.add('hidden');
    $('btn-signout').classList.add('hidden');
  }

  function showConsole() {
    $('auth-gate').classList.add('hidden');
    $('console-shell').classList.remove('hidden');
    $('btn-signout').classList.remove('hidden');
  }

  function getLicenseStatus(lic) {
    if (lic.revoked) return 'revoked';
    const now = state.health?.server_time || Math.floor(Date.now() / 1000);
    if (lic.expires_at !== 0 && now > lic.expires_at) return 'expired';
    return 'active';
  }

  function updateMetrics() {
    let active = 0;
    let revoked = 0;
    let seats = 0;
    for (const l of state.licenses) {
      const st = getLicenseStatus(l);
      if (st === 'active') active++;
      if (l.revoked) revoked++;
      seats += l.active_seats || 0;
    }
    $('metric-total').textContent = String(state.licenses.length);
    $('metric-active').textContent = String(active);
    $('metric-revoked').textContent = String(revoked);
    $('metric-seats').textContent = String(seats);
  }

  function renderLicensesTable() {
    const query = $('search-input').value.trim().toLowerCase();
    const filter = $('filter-status').value;
    const tbody = $('licenses-tbody');

    const rows = state.licenses.filter((l) => {
      const st = getLicenseStatus(l);
      if (filter !== 'all' && st !== filter) return false;
      if (!query) return true;
      const hay = `${l.license_id} ${l.product_id} ${l.licensee} ${l.hwid_bound || ''}`.toLowerCase();
      return hay.includes(query);
    });

    if (rows.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="7">
            <div class="empty-state">
              <strong>暂无匹配的授权记录</strong>
              <span>点击右上角“+ 签发新授权”即可生成第一张 Ed25519 签名授权。</span>
            </div>
          </td>
        </tr>`;
      return;
    }

    tbody.innerHTML = rows
      .map((l) => {
        const st = getLicenseStatus(l);
        const badgeHtml =
          st === 'active'
            ? '<span class="badge badge-ok">有效</span>'
            : st === 'revoked'
            ? '<span class="badge badge-danger">已吊销</span>'
            : '<span class="badge badge-warn">已过期</span>';
        const validity =
          l.expires_at === 0
            ? '<span class="badge badge-neutral">永久</span>'
            : `<span class="mono">${escapeHtml(formatTime(l.expires_at))}</span>`;
        const hwidTag = l.hwid_bound
          ? `<div class="cell-secondary mono">HWID: ${escapeHtml(l.hwid_bound.slice(0, 17))}…</div>`
          : '';
        return `
          <tr data-id="${l.license_id}">
            <td class="mono">#${l.license_id}</td>
            <td>
              <div class="cell-primary">${escapeHtml(l.product_id)}</div>
              <div class="cell-secondary">${escapeHtml(l.licensee)}</div>
              ${hwidTag}
            </td>
            <td>${validity}</td>
            <td class="mono">${l.active_seats} / ${l.max_seats}</td>
            <td class="mono">0x${l.features.toString(16)}</td>
            <td>${badgeHtml}</td>
            <td style="text-align:right; white-space:nowrap;">
              <button class="btn btn-secondary btn-sm" data-action="detail" data-id="${l.license_id}">详情</button>
              <button class="btn btn-ghost btn-sm" data-action="copy" data-id="${l.license_id}">复制</button>
            </td>
          </tr>`;
      })
      .join('');
  }

  async function refreshLicenses() {
    try {
      const list = await apiFetch('/api/v1/admin/licenses', { admin: true });
      state.licenses = list;
      showConsole();
      updateMetrics();
      renderLicensesTable();
    } catch (err) {
      if (err.status === 401) {
        state.token = '';
        sessionStorage.removeItem(TOKEN_KEY);
        showAuthGate();
        toast('管理员令牌无效或已失效，请重新登录', true);
      } else {
        toast(`加载授权列表失败: ${err.message}`, true);
      }
    }
  }

  async function refreshCrl() {
    try {
      const crl = await apiFetch('/api/v1/crl');
      state.crl = crl;
      $('crl-seq').textContent = `#${crl.sequence}`;
      $('crl-issued').textContent = formatTime(crl.issued_at);
      $('crl-next').textContent = formatTime(crl.next_update);
      $('crl-count').textContent = String(crl.revoked_count);
      $('crl-armored-box').textContent = crl.armored_crl;
    } catch (err) {
      toast(`拉取 CRL 失败: ${err.message}`, true);
    }
  }

  async function openDetailDrawer(licenseId) {
    state.selectedLicenseId = licenseId;
    $('detail-drawer-backdrop').classList.remove('hidden');
    $('drawer-title').textContent = `授权 #${licenseId}`;
    $('drawer-body').innerHTML = '<p class="form-hint">加载详情中…</p>';

    try {
      const detail = await apiFetch(`/api/v1/admin/licenses/${licenseId}`, { admin: true });
      const l = detail.license;
      const st = getLicenseStatus(l);
      const seatsHtml =
        detail.activations.length === 0
          ? '<p class="form-hint">尚无已激活设备。</p>'
          : detail.activations
              .map(
                (a) => `
              <div class="seat-item">
                <div>
                  <div class="cell-primary">${escapeHtml(a.machine_name || '未命名设备')}</div>
                  <div class="cell-secondary mono">${escapeHtml(a.hwid)}</div>
                  <div class="cell-secondary">最近心跳: ${escapeHtml(formatTime(a.last_heartbeat))}</div>
                </div>
                <button class="btn btn-secondary btn-sm" data-unbind-hwid="${escapeHtml(a.hwid)}">强制解绑</button>
              </div>`
              )
              .join('');

      const auditHtml =
        detail.audit_logs.length === 0
          ? '<p class="form-hint">暂无审计日志。</p>'
          : detail.audit_logs
              .map(
                (log) => `
              <div class="audit-item">
                <div>
                  <span class="badge badge-neutral">${escapeHtml(log.action)}</span>
                  <span style="margin-left:8px;">${escapeHtml(log.detail)}</span>
                  ${log.hwid ? `<div class="cell-secondary mono">HWID: ${escapeHtml(log.hwid)}</div>` : ''}
                </div>
                <div class="cell-secondary mono" style="white-space:nowrap;">${escapeHtml(formatTime(log.timestamp))}</div>
              </div>`
              )
              .join('');

      const revokeSection = l.revoked
        ? `<div class="badge badge-danger">已吊销：${escapeHtml(l.revoked_reason || '')}</div>`
        : `
          <div class="stack">
            <h4 class="section-heading">吊销此授权</h4>
            <div class="toolbar">
              <input id="revoke-reason-input" class="input" style="flex:1;" placeholder="输入吊销原因（如退款/泄露）" value="revoked by admin console" />
              <button class="btn btn-danger" id="btn-confirm-revoke">吊销授权</button>
            </div>
          </div>`;

      $('drawer-body').innerHTML = `
        <div>
          <h4 class="section-heading">基础信息</h4>
          <div class="kv-list">
            <div class="kv-key">状态</div><div>${st === 'active' ? '<span class="badge badge-ok">有效</span>' : st === 'revoked' ? '<span class="badge badge-danger">已吊销</span>' : '<span class="badge badge-warn">已过期</span>'}</div>
            <div class="kv-key">Product ID</div><div class="mono">${escapeHtml(l.product_id)}</div>
            <div class="kv-key">客户</div><div>${escapeHtml(l.licensee)}</div>
            <div class="kv-key">签发时间</div><div class="mono">${escapeHtml(formatTime(l.issued_at))}</div>
            <div class="kv-key">到期时间</div><div class="mono">${escapeHtml(formatTime(l.expires_at))}</div>
            <div class="kv-key">席位配额</div><div class="mono">${l.active_seats} / ${l.max_seats}</div>
            <div class="kv-key">功能位图</div><div class="mono">0x${l.features.toString(16)}</div>
            <div class="kv-key">HWID 锁定</div><div class="mono">${escapeHtml(l.hwid_bound || '无（浮动授权）')}</div>
          </div>
        </div>

        <div class="stack">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <h4 class="section-heading" style="margin:0;">Armored License</h4>
            <div class="toolbar">
              <button class="btn btn-secondary btn-sm" id="btn-drawer-copy">复制</button>
              <button class="btn btn-secondary btn-sm" id="btn-drawer-download">下载 .lic</button>
              <button class="btn btn-ghost btn-sm" id="btn-drawer-sim">测试台 →</button>
            </div>
          </div>
          <pre class="code-block">${escapeHtml(l.armored_license)}</pre>
        </div>

        <div class="stack">
          <h4 class="section-heading">已激活设备席位 (${detail.activations.length})</h4>
          ${seatsHtml}
        </div>

        ${revokeSection}

        <div class="stack">
          <h4 class="section-heading">审计日志</h4>
          ${auditHtml}
        </div>
      `;

      $('btn-drawer-copy').onclick = () => copyText(l.armored_license, '已复制授权文本');
      $('btn-drawer-download').onclick = () =>
        downloadFile(`license-${l.license_id}.lic`, l.armored_license);
      $('btn-drawer-sim').onclick = () => {
        $('sim-product').value = l.product_id;
        $('sim-license').value = l.armored_license;
        if (l.hwid_bound) $('sim-hwid').value = l.hwid_bound;
        closeDetailDrawer();
        switchView('simulator');
      };

      const revokeBtn = $('btn-confirm-revoke');
      if (revokeBtn) {
        revokeBtn.onclick = async () => {
          const reason = $('revoke-reason-input').value.trim() || 'revoked by administrator';
          try {
            const res = await apiFetch(`/api/v1/admin/licenses/${l.license_id}/revoke`, {
              method: 'POST',
              admin: true,
              body: { reason },
            });
            toast(`授权 #${l.license_id} 已吊销（CRL #${res.crl_sequence}）`);
            await Promise.all([refreshHealth(), refreshLicenses(), openDetailDrawer(l.license_id)]);
          } catch (err) {
            toast(`吊销失败: ${err.message}`, true);
          }
        };
      }

      $('drawer-body').querySelectorAll('[data-unbind-hwid]').forEach((btn) => {
        btn.onclick = async () => {
          const hw = btn.getAttribute('data-unbind-hwid');
          try {
            await apiFetch(
              `/api/v1/admin/licenses/${l.license_id}/activations/${encodeURIComponent(hw)}`,
              { method: 'DELETE', admin: true }
            );
            toast('已解绑该设备席位');
            await Promise.all([refreshLicenses(), openDetailDrawer(l.license_id)]);
          } catch (err) {
            toast(`解绑失败: ${err.message}`, true);
          }
        };
      });
    } catch (err) {
      $('drawer-body').innerHTML = `<p class="badge badge-danger">加载失败：${escapeHtml(err.message)}</p>`;
    }
  }

  function closeDetailDrawer() {
    $('detail-drawer-backdrop').classList.add('hidden');
    state.selectedLicenseId = null;
  }

  function switchView(view) {
    document.querySelectorAll('.nav-tab').forEach((t) => {
      t.classList.toggle('active', t.dataset.view === view);
    });
    ['licenses', 'crl', 'simulator'].forEach((v) => {
      $(`view-${v}`).classList.toggle('hidden', v !== view);
    });
    if (view === 'crl') refreshCrl();
  }

  function syncFeaturesFromChecks() {
    let mask = 0;
    document.querySelectorAll('.feat-bit').forEach((cb) => {
      if (cb.checked) mask |= parseInt(cb.value, 10);
    });
    $('issue-features-hex').value = `0x${mask.toString(16)}`;
  }

  function syncChecksFromHex() {
    const raw = $('issue-features-hex').value.trim();
    const val = raw.startsWith('0x') || raw.startsWith('0X') ? parseInt(raw, 16) : parseInt(raw, 10);
    if (Number.isNaN(val)) return;
    document.querySelectorAll('.feat-bit').forEach((cb) => {
      const bit = parseInt(cb.value, 10);
      cb.checked = (val & bit) === bit;
    });
  }

  function randomHwid() {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    return Array.from(bytes)
      .map((b, i) => (i > 0 && i % 4 === 0 ? '-' : '') + b.toString(16).padStart(2, '0'))
      .join('');
  }

  function randomNonce16() {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  async function runSimulator(endpoint) {
    const product_id = $('sim-product').value.trim();
    const hwid = $('sim-hwid').value.trim();
    const armored_license = $('sim-license').value.trim();
    const machine_name = $('sim-machine').value.trim();
    if (!product_id || !hwid || !armored_license) {
      toast('请先填写 Product ID、HWID 和 Armored License', true);
      return;
    }
    const client_nonce = randomNonce16();
    const body =
      endpoint === 'activate'
        ? { product_id, armored_license, hwid, machine_name, client_nonce }
        : endpoint === 'heartbeat'
        ? { product_id, armored_license, hwid, client_nonce }
        : { product_id, armored_license, hwid };
    try {
      const res = await apiFetch(`/api/v1/client/${endpoint}`, { method: 'POST', body });
      $('sim-output').textContent = JSON.stringify(
        res ?? { status: '204 No Content (Deactivated)' },
        null,
        2
      );
      toast(`POST /api/v1/client/${endpoint} 成功`);
      refreshLicenses();
    } catch (err) {
      $('sim-output').textContent = JSON.stringify(
        { http_status: err.status, error: err.code, message: err.message },
        null,
        2
      );
      toast(`请求被拒绝 (${err.code})`, true);
    }
  }

  function bindEvents() {
    $('auth-form').onsubmit = async (e) => {
      e.preventDefault();
      state.token = $('admin-token-input').value.trim();
      sessionStorage.setItem(TOKEN_KEY, state.token);
      $('admin-token-input').value = '';
      await refreshLicenses();
    };

    $('btn-signout').onclick = () => {
      state.token = '';
      sessionStorage.removeItem(TOKEN_KEY);
      showAuthGate();
      toast('已退出管理员会话');
    };

    $('btn-copy-pubkey').onclick = () => {
      if (state.health?.public_key_base64) {
        copyText(state.health.public_key_base64, '已复制 Ed25519 公钥 (Base64)');
      }
    };

    document.querySelectorAll('.nav-tab').forEach((tab) => {
      tab.onclick = () => switchView(tab.dataset.view);
    });

    $('search-input').oninput = renderLicensesTable;
    $('filter-status').onchange = renderLicensesTable;
    $('btn-refresh').onclick = () => Promise.all([refreshHealth(), refreshLicenses()]);

    $('licenses-tbody').onclick = (e) => {
      const btn = e.target.closest('button[data-action]');
      if (!btn) return;
      const id = Number(btn.dataset.id);
      const lic = state.licenses.find((x) => x.license_id === id);
      if (!lic) return;
      if (btn.dataset.action === 'detail') openDetailDrawer(id);
      if (btn.dataset.action === 'copy') copyText(lic.armored_license, `已复制授权 #${id}`);
    };

    // Issue Modal
    const openIssue = () => {
      $('issued-result-box').classList.add('hidden');
      $('issue-modal-backdrop').classList.remove('hidden');
    };
    const closeIssue = () => $('issue-modal-backdrop').classList.add('hidden');

    $('btn-open-issue').onclick = openIssue;
    $('btn-close-issue').onclick = closeIssue;
    $('btn-cancel-issue').onclick = closeIssue;

    $('issue-perpetual').onchange = (e) => {
      $('issue-days').disabled = e.target.checked;
    };

    document.querySelectorAll('.feat-bit').forEach((cb) => {
      cb.onchange = syncFeaturesFromChecks;
    });
    $('issue-features-hex').oninput = syncChecksFromHex;

    $('issue-form').onsubmit = async (e) => {
      e.preventDefault();
      const rawFeat = $('issue-features-hex').value.trim();
      const features =
        rawFeat.startsWith('0x') || rawFeat.startsWith('0X')
          ? parseInt(rawFeat, 16)
          : parseInt(rawFeat, 10);
      if (Number.isNaN(features) || features < 0) {
        toast('功能位图格式无效', true);
        return;
      }
      const metadata = [];
      for (const line of $('issue-meta').value.split('\n')) {
        const t = line.trim();
        if (!t) continue;
        const idx = t.indexOf('=');
        if (idx === -1) {
          toast(`元数据行格式无效（需 key=value）: ${t}`, true);
          return;
        }
        metadata.push([t.slice(0, idx).trim(), t.slice(idx + 1).trim()]);
      }

      const hwidVal = $('issue-hwid').value.trim();
      const payload = {
        product_id: $('issue-product').value.trim(),
        licensee: $('issue-licensee').value.trim(),
        days: Number($('issue-days').value) || 365,
        perpetual: $('issue-perpetual').checked,
        max_seats: Number($('issue-seats').value) || 1,
        features,
        hwid: hwidVal || null,
        metadata,
      };

      try {
        const created = await apiFetch('/api/v1/admin/licenses', {
          method: 'POST',
          admin: true,
          body: payload,
        });
        state.lastIssued = created;
        $('issued-armored-text').textContent = created.armored_license;
        $('issued-result-box').classList.remove('hidden');
        toast(`已成功签发授权 #${created.license_id}`);
        refreshLicenses();
      } catch (err) {
        toast(`签发失败: ${err.message}`, true);
      }
    };

    $('btn-copy-issued').onclick = () => {
      if (state.lastIssued) copyText(state.lastIssued.armored_license, '已复制新签发授权');
    };
    $('btn-download-issued').onclick = () => {
      if (state.lastIssued) {
        downloadFile(`license-${state.lastIssued.license_id}.lic`, state.lastIssued.armored_license);
      }
    };
    $('btn-send-to-sim').onclick = () => {
      if (!state.lastIssued) return;
      $('sim-product').value = state.lastIssued.product_id;
      $('sim-license').value = state.lastIssued.armored_license;
      closeIssue();
      switchView('simulator');
    };

    // Drawer close
    $('btn-close-drawer').onclick = closeDetailDrawer;
    $('detail-drawer-backdrop').onclick = (e) => {
      if (e.target === $('detail-drawer-backdrop')) closeDetailDrawer();
    };

    // CRL
    $('btn-refresh-crl').onclick = refreshCrl;
    $('btn-copy-crl').onclick = () => {
      if (state.crl) copyText(state.crl.armored_crl, '已复制 Signed CRL');
    };
    $('btn-download-crl').onclick = () => {
      if (state.crl) downloadFile(`revoked-seq${state.crl.sequence}.crl`, state.crl.armored_crl);
    };

    // Simulator
    $('btn-gen-hwid').onclick = () => {
      $('sim-hwid').value = randomHwid();
    };
    $('btn-sim-activate').onclick = () => runSimulator('activate');
    $('btn-sim-heartbeat').onclick = () => runSimulator('heartbeat');
    $('btn-sim-deactivate').onclick = () => runSimulator('deactivate');
  }

  async function init() {
    bindEvents();
    $('sim-hwid').value = randomHwid();
    await refreshHealth();
    if (state.token) {
      await refreshLicenses();
    } else {
      showAuthGate();
    }
  }

  init();
})();
