(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  let shareDoc = null;

  // Safe element builder: uses textContent, never innerHTML (stops XSS from file names)
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function say(text, ok) {
    const m = $('vaultMsg');
    m.textContent = text;
    m.className = 'msg ' + (ok ? 'ok' : 'err');
  }
  const kb = (n) => (n / 1024).toFixed(1) + ' KB';
  const when = (s) => new Date(s.includes('T') ? s : s.replace(' ', 'T') + 'Z').toLocaleString();

  async function api(method, url, body) {
    const opt = { method, headers: {} };
    if (body instanceof FormData) opt.body = body;
    else if (body) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
    const res = await fetch(url, opt);
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  }

  function pickFile(cb) {
    const i = document.createElement('input');
    i.type = 'file';
    i.onchange = () => { if (i.files[0]) cb(i.files[0]); };
    i.click();
  }

  function mini(label, cls, fn) {
    const b = el('button', 'mini ' + cls, label);
    b.type = 'button';
    b.addEventListener('click', fn);
    return b;
  }

  // ===== UPLOAD =====
  async function upload(file) {
    if (file.size > 5 * 1024 * 1024) return say('File too large (max 5 MB)', false);
    const f = new FormData();
    f.append('file', file);
    say('Encrypting and uploading...', true);
    const r = await api('POST', '/api/documents', f);
    if (r.ok) { say('"' + r.data.name + '" was encrypted and stored.', true); loadDocs(); }
    else say(r.data.error || 'Upload failed', false);
  }

  const dz = $('dropzone'), fi = $('fileInput');
  dz.addEventListener('click', () => fi.click());
  fi.addEventListener('change', () => { if (fi.files[0]) upload(fi.files[0]); fi.value = ''; });
  ['dragenter', 'dragover'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add('drag'); }));
  ['dragleave', 'drop'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove('drag'); }));
  dz.addEventListener('drop', (e) => { const f = e.dataTransfer.files[0]; if (f) upload(f); });

  // ===== DOCUMENT ACTIONS =====
  async function download(d) {
    const res = await fetch('/api/documents/' + d.id + '/download');
    if (!res.ok) {
      const j = await res.json().catch(() => ({}));
      return say(j.error || 'Download failed', false);
    }
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = d.name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    say('Downloaded "' + d.name + '" (decrypted and integrity-checked).', true);
  }

  async function verify(d) {
    const r = await api('GET', '/api/documents/' + d.id + '/verify');
    if (!r.ok) return say(r.data.error || 'Verify failed', false);
    if (r.data.intact) say('"' + d.name + '" is intact. It has not been modified.', true);
    else say('"' + d.name + '" FAILED the integrity check. It was modified or corrupted!', false);
  }

  function replaceFile(d) {
    pickFile(async (file) => {
      const f = new FormData();
      f.append('file', file);
      const r = await api('PUT', '/api/documents/' + d.id, f);
      if (r.ok) { say('Content of "' + d.name + '" replaced (new encryption key used).', true); loadDocs(); }
      else say(r.data.error || 'Update failed', false);
    });
  }

  async function remove(d) {
    if (!confirm('Delete "' + d.name + '" permanently? This also removes all sharing.')) return;
    const r = await api('DELETE', '/api/documents/' + d.id);
    if (r.ok) { say('"' + d.name + '" deleted.', true); loadDocs(); }
    else say(r.data.error || 'Delete failed', false);
  }

  // ===== DOCUMENT LIST =====
  async function loadDocs() {
    const r = await api('GET', '/api/documents');
    const box = $('docList');
    box.replaceChildren();
    if (!r.ok) return say(r.data.error || 'Could not load documents', false);
    if (!r.data.length) { box.appendChild(el('p', 'empty', 'No documents yet. Upload one above.')); return; }

    r.data.forEach((d, i) => {
      const card = el('div', 'doc');
      card.style.animationDelay = i * 70 + 'ms';

      const top = el('div', 'doc-top');
      top.append(el('span', 'doc-icon', '🔒'), el('span', 'doc-name', d.name), el('span', 'badge ' + d.access, d.access));
      const meta = el('div', 'doc-meta', kb(d.size) + '  ·  owner: ' + d.owner + '  ·  ' + when(d.created_at));
      card.append(top, meta);
      if (d.expires_at) card.appendChild(el('div', 'chip warn', 'access expires ' + new Date(d.expires_at).toLocaleString()));

      const actions = el('div', 'doc-actions');
      actions.appendChild(mini('Download', 'primary', () => download(d)));
      actions.appendChild(mini('Verify', '', () => verify(d)));
      if (d.access === 'owner' || d.access === 'editor') actions.appendChild(mini('Replace', '', () => replaceFile(d)));
      if (d.access === 'owner') {
        actions.appendChild(mini('Share', '', () => openShare(d)));
        actions.appendChild(mini('Delete', 'danger', () => remove(d)));
      }
      card.appendChild(actions);
      box.appendChild(card);
    });
  }

  // ===== SHARE DIALOG =====
  function openShare(d) {
    shareDoc = d;
    $('shareName').textContent = d.name;
    $('shareMsg').textContent = '';
    $('shareForm').reset();
    $('shareDlg').showModal();
    loadShares();
  }

  async function loadShares() {
    const box = $('shareList');
    box.replaceChildren();
    const r = await api('GET', '/api/documents/' + shareDoc.id + '/shares');
    if (!r.ok) return;
    if (!r.data.length) { box.appendChild(el('p', 'empty', 'Not shared with anyone.')); return; }
    r.data.forEach((s) => {
      const row = el('div', 'share-row');
      const exp = s.expires_at ? ' · until ' + new Date(s.expires_at).toLocaleString() : '';
      row.append(el('span', '', s.username + ' (' + s.role + ')' + exp));
      row.appendChild(mini('Revoke', 'danger', async () => {
        const x = await api('DELETE', '/api/documents/' + shareDoc.id + '/share/' + s.userId);
        const m = $('shareMsg');
        m.textContent = x.ok ? 'Access revoked for ' + s.username + '.' : (x.data.error || 'Failed');
        m.className = 'msg ' + (x.ok ? 'ok' : 'err');
        loadShares();
      }));
      box.appendChild(row);
    });
  }

  $('shareForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const body = { username: String(f.get('username')).trim(), role: f.get('role') };
    if (f.get('hours')) body.hours = Number(f.get('hours'));
    const r = await api('POST', '/api/documents/' + shareDoc.id + '/share', body);
    const m = $('shareMsg');
    m.textContent = r.ok ? 'Shared with ' + body.username + '.' : (r.data.error || 'Share failed');
    m.className = 'msg ' + (r.ok ? 'ok' : 'err');
    if (r.ok) { e.target.reset(); loadShares(); }
  });
  $('closeDlg').addEventListener('click', () => { $('shareDlg').close(); loadDocs(); });

  // ===== ADMIN PANEL =====
  function table(tbl, headers, rows) {
    tbl.replaceChildren();
    const tr = el('tr');
    headers.forEach((h) => tr.appendChild(el('th', '', h)));
    tbl.appendChild(tr);
    rows.forEach((cells) => {
      const row = el('tr');
      cells.forEach((c, idx) => {
        const bad = idx === 3 && /DENIED|FAIL|BLOCKED/.test(String(c));
        row.appendChild(el('td', bad ? 'bad' : '', c === null || c === undefined ? '' : String(c)));
      });
      tbl.appendChild(row);
    });
  }

  async function loadAudit() {
    const r = await api('GET', '/api/admin/audit');
    if (!r.ok) return;
    table($('auditTable'), ['#', 'Time', 'User', 'Action', 'Document', 'IP', 'Details'],
      r.data.map((a) => [a.id, new Date(a.ts).toLocaleString(), a.user_id, a.action,
        a.document_id ? a.document_id.slice(0, 8) + '…' : '', a.ip, a.details]));
  }
  async function loadUsers() {
    const r = await api('GET', '/api/admin/users');
    if (!r.ok) return;
    table($('userTable'), ['ID', 'Username', 'Role', 'Created'],
      r.data.map((u) => [u.id, u.username, u.role, u.created_at]));
  }

  $('verifyChainBtn').addEventListener('click', async () => {
    const r = await api('GET', '/api/admin/audit/verify');
    const c = $('chainStatus');
    if (r.data.valid) { c.textContent = 'Chain valid (' + r.data.entries + ' entries)'; c.className = 'chip ok'; }
    else { c.textContent = 'TAMPERING DETECTED at entry #' + r.data.brokenAtId; c.className = 'chip bad'; }
    loadAudit();
  });
  $('refreshAuditBtn').addEventListener('click', loadAudit);

  // Called by app.js after login
  window.loadVault = function (user) {
    $('vaultMsg').textContent = '';
    $('chainStatus').textContent = '';
    const isAdmin = user.role === 'admin';
    $('adminPanel').hidden = !isAdmin;
    loadDocs();
    if (isAdmin) { loadAudit(); loadUsers(); }
  };
})();