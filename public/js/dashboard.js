(function () {
  'use strict';
  const token = localStorage.getItem('ghee_token');
  if (!token) {
    window.location.replace('login.html');
    return;
  }

  let apps = [];
  let activeAppId = '';
  let state = null;
  let secretsRevealed = false;
  let activeSdk = 'curl';
  let currentRole = 'owner';

  const alertEl = document.getElementById('dash-alert');
  const appSelect = document.getElementById('app-select');
  const pageTitle = document.getElementById('page-title');
  const aside = document.getElementById('ka-aside');
  const backdrop = document.getElementById('ka-backdrop');

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function showAlert(msg, ok = true) {
    alertEl.hidden = false;
    alertEl.className = 'alert ' + (ok ? 'ok' : 'err');
    alertEl.textContent = msg;
    setTimeout(() => { alertEl.hidden = true; }, 3200);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      ...opts,
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer ' + token,
        ...(opts.headers || {}),
      },
    });
    if (res.status === 401) {
      localStorage.removeItem('ghee_token');
      window.location.replace('login.html');
      throw new Error('Session expired');
    }
    const data = await res.json();
    if (!res.ok || data.success === false) {
      throw new Error(data.message || 'Request failed');
    }
    return data;
  }

  // Mobile sidebar toggle
  function closeSidebar() {
    aside?.classList.remove('open');
    backdrop?.classList.remove('open');
  }
  document.getElementById('ka-burger')?.addEventListener('click', () => {
    aside?.classList.toggle('open');
    backdrop?.classList.toggle('open');
  });
  backdrop?.addEventListener('click', closeSidebar);

  // Aside App / Account tabs
  document.querySelectorAll('.ka-atab').forEach((tab) => {
    tab.addEventListener('click', () => {
      const t = tab.dataset.atab;
      document.querySelectorAll('.ka-atab').forEach((x) => x.classList.toggle('active', x === tab));
      document.getElementById('ka-nav-app')?.classList.toggle('active', t === 'app');
      document.getElementById('ka-nav-account')?.classList.toggle('active', t === 'account');
    });
  });

  // Navigation
  document.querySelectorAll('.ka-nav-item[data-sec]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const sec = btn.dataset.sec;
      document.querySelectorAll('.ka-nav-item[data-sec]').forEach((b) => b.classList.toggle('active', b === btn));
      document.querySelectorAll('.dash-section').forEach((s) => s.classList.toggle('active', s.id === 'sec-' + sec));
      pageTitle.textContent = btn.querySelector('span')?.textContent || sec;
      closeSidebar();
    });
  });

  document.getElementById('logout-btn')?.addEventListener('click', () => {
    localStorage.removeItem('ghee_token');
    localStorage.removeItem('ghee_user');
    window.location.replace('login.html');
  });

  // Copy & Reveal buttons
  document.querySelectorAll('.copy-field').forEach((btn) => {
    btn.addEventListener('click', () => {
      const el = document.getElementById(btn.dataset.target);
      if (!el) return;
      navigator.clipboard.writeText(el.value).then(() => {
        const orig = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = orig; }, 1200);
      }).catch(() => {});
    });
  });

  document.getElementById('toggle-secrets-btn')?.addEventListener('click', (e) => {
    secretsRevealed = !secretsRevealed;
    document.getElementById('cred-secret').type = secretsRevealed ? 'text' : 'password';
    document.getElementById('cred-sellerkey').type = secretsRevealed ? 'text' : 'password';
    e.target.textContent = secretsRevealed ? 'Hide Secrets' : 'Reveal Secrets';
  });

  async function loadApps() {
    const d = await api('/api/dashboard/apps');
    apps = d.apps || [];
    appSelect.innerHTML = apps.map((a) => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join('');
    if (!activeAppId || !apps.some((a) => a.id === activeAppId)) {
      activeAppId = apps[0]?.id || '';
    }
    appSelect.value = activeAppId;
    if (activeAppId) await loadOverview();
  }

  async function loadOverview() {
    if (!activeAppId) return;
    state = await api(`/api/dashboard/apps/${encodeURIComponent(activeAppId)}/overview`);
    const { app, stats } = state;

    document.getElementById('st-users').textContent = stats.users;
    document.getElementById('st-keys').textContent = stats.licenses;
    document.getElementById('st-unused').textContent = stats.unusedLicenses;
    document.getElementById('st-online').textContent = stats.onlineSessions;

    document.getElementById('cred-name').value = app.name;
    document.getElementById('cred-ownerid').value = app.ownerid;
    document.getElementById('cred-secret').value = app.secret;
    document.getElementById('cred-sellerkey').value = app.sellerkey;

    renderSdkSnippet();

    document.getElementById('set-name').value = app.name;
    document.getElementById('set-ver').value = app.ver || '1.0';
    document.getElementById('set-hash').value = app.hash || '';
    document.getElementById('set-hwid').value = String(Boolean(app.hwidcheck));
    document.getElementById('set-paused').value = String(Boolean(app.paused));
    const msgs = app.messages || {};
    document.getElementById('msg-paused').value = msgs.paused || '';
    document.getElementById('msg-keynotfound').value = msgs.keynotfound || '';
    document.getElementById('msg-hwidmismatch').value = msgs.hwidmismatch || '';
    document.getElementById('msg-noactivesubs').value = msgs.noactivesubs || '';

    renderTables();
  }

  function renderSdkSnippet() {
    if (!state || !state.app) return;
    const { app } = state;
    const el = document.getElementById('quick-init-code');
    if (!el) return;
    if (activeSdk === 'curl') {
      el.textContent = `curl -X POST https://gheeauth.vercel.app/api/1.2/ \\\n  -H "Content-Type: application/json" \\\n  -d '{"type":"init","name":"${app.name}","ownerid":"${app.ownerid}","ver":"${app.ver || '1.0'}"}'`;
    } else if (activeSdk === 'cs') {
      el.textContent = `public static api GheeAuth = new api(\n    name: "${app.name}",\n    ownerid: "${app.ownerid}",\n    secret: "${app.secret}",\n    version: "${app.ver || '1.0'}"\n); // Set endpoint: https://gheeauth.vercel.app/api/1.2/`;
    } else if (activeSdk === 'cpp') {
      el.textContent = `std::string name = "${app.name}";\nstd::string ownerid = "${app.ownerid}";\nstd::string secret = "${app.secret}";\nstd::string version = "${app.ver || '1.0'}";\nstd::string url = "https://gheeauth.vercel.app/api/1.2/";`;
    } else {
      el.textContent = `import requests\nr = requests.post("https://gheeauth.vercel.app/api/1.2/", json={\n    "type": "init",\n    "name": "${app.name}",\n    "ownerid": "${app.ownerid}",\n    "ver": "${app.ver || '1.0'}"\n}).json()`;
    }
  }

  function fmtExp(subs) {
    if (!subs || !subs.length) return 'None';
    const e = Number(subs[0].expiry);
    if (e === 0) return 'Lifetime';
    return new Date(e * 1000).toLocaleDateString();
  }

  function renderTables() {
    if (!state) return;
    const licQ = (document.getElementById('lic-search')?.value || '').toLowerCase();
    const usrQ = (document.getElementById('usr-search')?.value || '').toLowerCase();

    const filteredLics = (state.licenses || []).filter((l) =>
      !licQ || l.key.toLowerCase().includes(licQ) || (l.note || '').toLowerCase().includes(licQ) || (l.used_by || '').toLowerCase().includes(licQ)
    );
    document.getElementById('tbl-licenses').innerHTML = filteredLics.map((l) => `
      <tr>
        <td class="mono">${esc(l.key)}</td>
        <td>${l.days < 0 ? 'Lifetime' : l.days + 'd'}</td>
        <td>${esc(l.level)}</td>
        <td><span class="pill ${l.banned ? 'pill-err' : l.used ? 'pill-warn' : 'pill-ok'}">${l.banned ? 'Banned' : l.used ? 'Used' : 'Unused'}</span></td>
        <td>${esc(l.used_by || '—')}</td>
        <td>${esc(l.note || '—')}</td>
        <td class="actions-row">
          <button class="btn btn-secondary btn-sm" onclick="licAction('${esc(l.key)}','${l.banned ? 'unban' : 'ban'}')">${l.banned ? 'Unban' : 'Ban'}</button>
          <button class="btn btn-danger btn-sm" onclick="licAction('${esc(l.key)}','delete')">Del</button>
        </td>
      </tr>
    `).join('') || '<tr><td colspan="7">No licenses found.</td></tr>';

    const filteredUsers = (state.users || []).filter((u) =>
      !usrQ || u.username.toLowerCase().includes(usrQ) || (u.hwid || '').toLowerCase().includes(usrQ) || (u.ip || '').toLowerCase().includes(usrQ)
    );
    document.getElementById('tbl-users').innerHTML = filteredUsers.map((u) => `
      <tr>
        <td>${esc(u.username)}</td>
        <td class="mono">${esc(u.hwid || '—')}</td>
        <td class="mono">${esc(u.ip || '—')}</td>
        <td>${esc(fmtExp(u.subscriptions))}</td>
        <td><span class="pill ${u.banned ? 'pill-err' : 'pill-ok'}">${u.banned ? 'Banned' : 'Active'}</span></td>
        <td class="actions-row">
          <button class="btn btn-secondary btn-sm" onclick="userAction('${esc(u.username)}','reset_hwid')">Reset HWID</button>
          <button class="btn btn-secondary btn-sm" onclick="userAction('${esc(u.username)}','extend')">+7d</button>
          <button class="btn btn-secondary btn-sm" onclick="userAction('${esc(u.username)}','${u.banned ? 'unban' : 'ban'}')">${u.banned ? 'Unban' : 'Ban'}</button>
          <button class="btn btn-danger btn-sm" onclick="userAction('${esc(u.username)}','delete')">Del</button>
        </td>
      </tr>
    `).join('') || '<tr><td colspan="6">No users found.</td></tr>';

    document.getElementById('tbl-subs').innerHTML = (state.subscriptions || []).map((s) => `
      <tr><td>${esc(s.name)}</td><td>${esc(s.level)}</td><td><button class="btn btn-danger btn-sm" onclick="delItem('subscriptions','${esc(s.id)}')">Del</button></td></tr>
    `).join('');

    document.getElementById('tbl-vars').innerHTML = (state.vars || []).map((v) => `
      <tr><td class="mono">${esc(v.varid)}</td><td>${esc(v.msg)}</td><td><button class="btn btn-danger btn-sm" onclick="delItem('vars','${esc(v.id)}')">Del</button></td></tr>
    `).join('');

    document.getElementById('tbl-files').innerHTML = (state.files || []).map((f) => `
      <tr><td class="mono">${esc(f.id)}</td><td class="mono">${esc(f.url)}</td><td><button class="btn btn-danger btn-sm" onclick="delItem('files','${esc(f.id)}')">Del</button></td></tr>
    `).join('');

    document.getElementById('tbl-webhooks').innerHTML = (state.webhooks || []).map((w) => `
      <tr><td class="mono">${esc(w.webid)}</td><td class="mono">${esc(w.baselink)}</td><td><button class="btn btn-danger btn-sm" onclick="delItem('webhooks','${esc(w.id)}')">Del</button></td></tr>
    `).join('');

    document.getElementById('tbl-blacks').innerHTML = (state.blacklists || []).map((b) => `
      <tr><td class="mono">${esc(b.hwid || '—')}</td><td class="mono">${esc(b.ip || '—')}</td><td>${esc(b.reason)}</td><td><button class="btn btn-danger btn-sm" onclick="delItem('blacklists','${esc(b.id)}')">Del</button></td></tr>
    `).join('');

    document.getElementById('tbl-sessions').innerHTML = (state.sessions || []).map((s) => `
      <tr><td class="mono">${esc(s.id)}</td><td>${esc(s.user || '—')}</td><td>${s.validated ? 'Yes' : 'No'}</td><td>${new Date(s.expiry * 1000).toLocaleTimeString()}</td></tr>
    `).join('') || '<tr><td colspan="4">No active sessions.</td></tr>';

    document.getElementById('tbl-logs').innerHTML = (state.logs || []).map((l) => `
      <tr><td>${new Date(l.logdate * 1000).toLocaleString()}</td><td>${esc(l.credential || '—')}</td><td>${esc(l.pcuser)}</td><td>${esc(l.logdata)}</td></tr>
    `).join('') || '<tr><td colspan="4">No logs recorded.</td></tr>';

    document.getElementById('tbl-chats').innerHTML = (state.chats || []).slice().reverse().map((c) => `
      <tr><td>${esc(c.channel)}</td><td>${esc(c.author)}</td><td>${esc(c.message)}</td><td>${new Date(c.timestamp * 1000).toLocaleTimeString()}</td></tr>
    `).join('') || '<tr><td colspan="4">No chat messages.</td></tr>';

    document.getElementById('tbl-mutes').innerHTML = (state.chatmutes || []).map((m) => `
      <tr><td>${esc(m.user)}</td><td><button class="btn btn-danger btn-sm" onclick="delItem('chats/mutes','${esc(m.id)}')">Unmute</button></td></tr>
    `).join('') || '<tr><td colspan="2">No muted users.</td></tr>';

    document.getElementById('tbl-tokens').innerHTML = (state.tokens || []).map((t) => `
      <tr>
        <td class="mono">${esc(t.token)}</td>
        <td>${esc(t.days)}d</td>
        <td>${esc(t.level)}</td>
        <td><span class="pill ${t.used ? 'pill-warn' : 'pill-ok'}">${t.used ? 'Used' : 'Active'}</span></td>
        <td><button class="btn btn-danger btn-sm" onclick="delItem('tokens','${esc(t.id)}')">Del</button></td>
      </tr>
    `).join('') || '<tr><td colspan="5">No tokens generated.</td></tr>';

    const tblMgr = document.getElementById('tbl-managers');
    if (tblMgr) {
      tblMgr.innerHTML = (state.managers || []).map((m) => `
        <tr>
          <td>${esc(m.username)}</td>
          <td class="mono">${esc(m.sellerkey)} <button class="btn btn-secondary btn-sm" onclick="navigator.clipboard.writeText('${esc(m.sellerkey)}');showAlert('Seller key copied.')">Copy</button></td>
          <td><span class="pill ${m.enabled ? 'pill-ok' : 'pill-err'}">${m.enabled ? 'Active' : 'Disabled'}</span></td>
          <td class="actions-row">
            <button class="btn btn-secondary btn-sm" onclick="mgrAction('${esc(m.username)}','toggle')">${m.enabled ? 'Disable' : 'Enable'}</button>
            <button class="btn btn-secondary btn-sm" onclick="mgrAction('${esc(m.username)}','rotate_key')">Rotate Key</button>
            <button class="btn btn-danger btn-sm" onclick="mgrAction('${esc(m.username)}','delete')">Del</button>
          </td>
        </tr>
      `).join('') || '<tr><td colspan="4">No resellers/managers created yet.</td></tr>';
    }
  }

  document.getElementById('lic-search')?.addEventListener('input', renderTables);
  document.getElementById('usr-search')?.addEventListener('input', renderTables);

  window.mgrAction = async (username, action) => {
    try {
      await api(`/api/dashboard/apps/${activeAppId}/managers/action`, { method: 'POST', body: JSON.stringify({ username, action }) });
      showAlert('Reseller updated.');
      await loadOverview();
    } catch (e) { showAlert(e.message, false); }
  };

  document.getElementById('form-add-manager')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/managers`, {
        method: 'POST',
        body: JSON.stringify({
          username: document.getElementById('mgr-user').value,
          password: document.getElementById('mgr-pass').value,
        }),
      });
      e.target.reset();
      showAlert('Reseller login & Seller Key created.');
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  window.licAction = async (key, action) => {
    try {
      await api(`/api/dashboard/apps/${activeAppId}/licenses/action`, { method: 'POST', body: JSON.stringify({ key, action }) });
      showAlert('License updated.');
      await loadOverview();
    } catch (e) { showAlert(e.message, false); }
  };

  window.userAction = async (username, action) => {
    try {
      await api(`/api/dashboard/apps/${activeAppId}/users/action`, { method: 'POST', body: JSON.stringify({ username, action, days: 7 }) });
      showAlert('User updated.');
      await loadOverview();
    } catch (e) { showAlert(e.message, false); }
  };

  window.delItem = async (col, id) => {
    try {
      await api(`/api/dashboard/apps/${activeAppId}/${col}/${encodeURIComponent(id)}`, { method: 'DELETE' });
      showAlert('Deleted.');
      await loadOverview();
    } catch (e) { showAlert(e.message, false); }
  };

  appSelect.addEventListener('change', () => { activeAppId = appSelect.value; loadOverview(); });
  document.getElementById('refresh-btn').addEventListener('click', loadOverview);

  let pendingConfirmFn = null;

  function openModal(id) {
    const el = document.getElementById(id);
    if (el) el.hidden = false;
  }
  function closeModal(id) {
    const el = document.getElementById(id);
    if (el) el.hidden = true;
  }
  document.querySelectorAll('[data-close]').forEach((btn) => {
    btn.addEventListener('click', () => closeModal(btn.dataset.close));
  });
  document.querySelectorAll('.ka-modal-overlay').forEach((ov) => {
    ov.addEventListener('click', (e) => {
      if (e.target === ov) ov.hidden = true;
    });
  });
  document.getElementById('confirm-ok-btn')?.addEventListener('click', async () => {
    const fn = pendingConfirmFn;
    pendingConfirmFn = null;
    closeModal('modal-confirm');
    if (typeof fn === 'function') await fn();
  });

  document.getElementById('new-app-btn').addEventListener('click', () => {
    const inp = document.getElementById('new-app-name');
    if (inp) inp.value = '';
    openModal('modal-new-app');
    setTimeout(() => inp?.focus(), 50);
  });

  document.getElementById('form-new-app')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = document.getElementById('new-app-name')?.value.trim();
    if (!name) return;
    try {
      const d = await api('/api/dashboard/apps', { method: 'POST', body: JSON.stringify({ name }) });
      activeAppId = d.app.id;
      closeModal('modal-new-app');
      await loadApps();
      showAlert('Application created.');
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('form-gen-license').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/licenses`, {
        method: 'POST',
        body: JSON.stringify({
          amount: Number(document.getElementById('lic-amount').value),
          days: Number(document.getElementById('lic-days').value),
          level: Number(document.getElementById('lic-level').value),
          mask: document.getElementById('lic-mask').value,
          note: document.getElementById('lic-note').value,
        }),
      });
      showAlert('License(s) generated.');
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('btn-del-unused').addEventListener('click', () => window.licAction('', 'delunused'));
  document.getElementById('btn-del-all-lic').addEventListener('click', () => window.licAction('', 'delall'));

  document.getElementById('btn-export-lic')?.addEventListener('click', () => {
    const unused = (state?.licenses || []).filter((l) => !l.used && !l.banned).map((l) => l.key);
    if (!unused.length) return showAlert('No unused keys to export.', false);
    const blob = new Blob([unused.join('\n')], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `${state.app?.name || 'gheeauth'}-keys.txt`;
    a.click();
  });

  document.getElementById('sdk-tabs')?.addEventListener('click', (e) => {
    const tab = e.target.closest('.sdk-tab');
    if (tab) {
      activeSdk = tab.dataset.sdk;
      document.querySelectorAll('.sdk-tab').forEach((b) => {
        b.classList.toggle('btn-primary', b === tab);
        b.classList.toggle('btn-secondary', b !== tab);
      });
      renderSdkSnippet();
    }
  });

  document.getElementById('copy-sdk-btn')?.addEventListener('click', (e) => {
    const txt = document.getElementById('quick-init-code')?.textContent || '';
    navigator.clipboard.writeText(txt).then(() => {
      e.target.textContent = 'Copied';
      setTimeout(() => { e.target.textContent = 'Copy'; }, 1200);
    }).catch(() => {});
  });

  document.getElementById('form-send-chat')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/chats/send`, {
        method: 'POST',
        body: JSON.stringify({ channel: document.getElementById('chat-ch').value, message: document.getElementById('chat-msg').value }),
      });
      document.getElementById('chat-msg').value = '';
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('form-mute-chat')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/chats/mute`, {
        method: 'POST',
        body: JSON.stringify({ user: document.getElementById('mute-user').value }),
      });
      e.target.reset();
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('btn-clear-chat')?.addEventListener('click', async () => {
    try {
      await api(`/api/dashboard/apps/${activeAppId}/chats/clear`, { method: 'POST' });
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('form-gen-token')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/tokens`, {
        method: 'POST',
        body: JSON.stringify({
          amount: Number(document.getElementById('tok-amount').value),
          days: Number(document.getElementById('tok-days').value),
          level: Number(document.getElementById('tok-level').value),
        }),
      });
      showAlert('Token(s) generated.');
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('form-messages')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/settings`, {
        method: 'PATCH',
        body: JSON.stringify({
          messages: {
            paused: document.getElementById('msg-paused').value,
            keynotfound: document.getElementById('msg-keynotfound').value,
            hwidmismatch: document.getElementById('msg-hwidmismatch').value,
            noactivesubs: document.getElementById('msg-noactivesubs').value,
          },
        }),
      });
      showAlert('Custom messages saved.');
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('btn-delete-app')?.addEventListener('click', () => {
    document.getElementById('confirm-title').textContent = 'Delete Application';
    document.getElementById('confirm-msg').textContent = 'Delete this application and all its keys, users, and settings? This cannot be undone.';
    pendingConfirmFn = async () => {
      try {
        await api(`/api/dashboard/apps/${activeAppId}`, { method: 'DELETE' });
        activeAppId = '';
        showAlert('Application deleted.');
        await loadApps();
      } catch (err) { showAlert(err.message, false); }
    };
    openModal('modal-confirm');
  });

  document.getElementById('form-add-user').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/users`, {
        method: 'POST',
        body: JSON.stringify({
          username: document.getElementById('usr-name').value,
          password: document.getElementById('usr-pass').value,
          days: Number(document.getElementById('usr-days').value),
          subscription: document.getElementById('usr-sub').value,
        }),
      });
      e.target.reset();
      showAlert('User created.');
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('form-add-sub').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/subscriptions`, {
        method: 'POST',
        body: JSON.stringify({ name: document.getElementById('sub-name').value, level: Number(document.getElementById('sub-level').value) }),
      });
      e.target.reset();
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('form-add-var').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/vars`, {
        method: 'POST',
        body: JSON.stringify({ varid: document.getElementById('var-id').value, msg: document.getElementById('var-msg').value }),
      });
      e.target.reset();
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('form-add-file').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/files`, {
        method: 'POST',
        body: JSON.stringify({ id: document.getElementById('file-id').value, url: document.getElementById('file-url').value }),
      });
      e.target.reset();
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('form-add-wh').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/webhooks`, {
        method: 'POST',
        body: JSON.stringify({ webid: document.getElementById('wh-id').value, baselink: document.getElementById('wh-url').value }),
      });
      e.target.reset();
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('form-add-bl').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/blacklists`, {
        method: 'POST',
        body: JSON.stringify({ hwid: document.getElementById('bl-hwid').value, ip: document.getElementById('bl-ip').value, reason: document.getElementById('bl-reason').value }),
      });
      e.target.reset();
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('btn-kill-sessions').addEventListener('click', async () => {
    try {
      await api(`/api/dashboard/apps/${activeAppId}/sessions/killall`, { method: 'POST' });
      showAlert('All sessions terminated.');
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('form-settings').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/dashboard/apps/${activeAppId}/settings`, {
        method: 'PATCH',
        body: JSON.stringify({
          name: document.getElementById('set-name').value,
          ver: document.getElementById('set-ver').value,
          hash: document.getElementById('set-hash').value,
          hwidcheck: document.getElementById('set-hwid').value === 'true',
          paused: document.getElementById('set-paused').value === 'true',
        }),
      });
      showAlert('Settings saved.');
      await loadApps();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('btn-rotate-seller').addEventListener('click', async () => {
    try {
      await api(`/api/dashboard/apps/${activeAppId}/settings`, { method: 'PATCH', body: JSON.stringify({ rotateSellerKey: true }) });
      showAlert('Seller key rotated.');
      await loadOverview();
    } catch (err) { showAlert(err.message, false); }
  });

  async function refreshUserAnd2FA() {
    try {
      const me = await api('/api/auth/me');
      const un = me.user.username || 'admin';
      currentRole = me.user.role || 'owner';
      document.getElementById('top-username').textContent = un;
      document.getElementById('side-username').textContent = un;
      document.getElementById('top-avatar').textContent = un[0].toUpperCase();
      document.getElementById('side-avatar').textContent = un[0].toUpperCase();
      const roleBadge = document.getElementById('side-role-badge');
      if (roleBadge) roleBadge.textContent = currentRole === 'manager' ? 'Reseller' : 'Owner';
      if (currentRole === 'manager') {
        document.getElementById('new-app-btn')?.setAttribute('hidden', '');
        document.querySelectorAll('.owner-only, [data-sec="vars"], [data-sec="files"], [data-sec="webhooks"], [data-sec="blacklists"], [data-sec="sessions"], [data-sec="logs"], [data-sec="settings"], [data-sec="chats"], [data-sec="tokens"]').forEach((el) => {
          el.style.display = 'none';
        });
        document.querySelector('[data-atab="account"]')?.setAttribute('hidden', '');
      }
      document.getElementById('twofa-status').textContent = me.user.totp_enabled ? 'Status: 2FA Enabled' : 'Status: 2FA Disabled';
    } catch {}
  }

  document.getElementById('btn-2fa-setup').addEventListener('click', async () => {
    try {
      const d = await api('/api/auth/2fa/setup', { method: 'POST' });
      document.getElementById('twofa-secret').value = d.secret;
      document.getElementById('twofa-box').hidden = false;
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('btn-2fa-enable').addEventListener('click', async () => {
    try {
      await api('/api/auth/2fa/enable', { method: 'POST', body: JSON.stringify({ code: document.getElementById('twofa-code').value }) });
      document.getElementById('twofa-box').hidden = true;
      showAlert('2FA enabled.');
      await refreshUserAnd2FA();
    } catch (err) { showAlert(err.message, false); }
  });

  document.getElementById('btn-2fa-disable').addEventListener('click', async () => {
    try {
      await api('/api/auth/2fa/disable', { method: 'POST' });
      showAlert('2FA disabled.');
      await refreshUserAnd2FA();
    } catch (err) { showAlert(err.message, false); }
  });

  loadApps().then(refreshUserAnd2FA).catch((e) => showAlert(e.message, false));
})();
