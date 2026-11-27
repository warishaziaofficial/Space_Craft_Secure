const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const db = require('../db');

const BASE = 'http://localhost:3000';
const STORAGE = path.join(__dirname, '..', 'storage');
let pass = 0, fail = 0;

function check(name, cond, info = '') {
  console.log((cond ? 'PASS' : 'FAIL') + ' - ' + name + (info ? '   [' + info + ']' : ''));
  cond ? pass++ : fail++;
}
const section = (t) => console.log('\n=== ' + t + ' ===');

async function login(u, p) {
  const r = await fetch(BASE + '/api/auth/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: u, password: p }),
  });
  if (!r.ok) throw new Error('Login failed for ' + u + '. Did you run node seed.js ?');
  return r.headers.getSetCookie()[0].split(';')[0];
}

async function api(cookie, method, url, body) {
  const opt = { method, headers: { Cookie: cookie } };
  if (body instanceof FormData) opt.body = body;
  else if (body) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch(BASE + url, opt);
  const ct = r.headers.get('content-type') || '';
  const data = ct.includes('json') ? await r.json() : await r.text();
  return { status: r.status, data };
}

function fileForm(text, name) {
  const f = new FormData();
  f.append('file', new Blob([text]), name);
  return f;
}

(async () => {
  const alice = await login('alice', 'AlicePass#12345');
  const bob = await login('bob', 'BobPass#123456');
  const admin = await login('admin', 'AdminPass#12345');

  const SECRET = 'TOP SECRET alice payroll data 12345';
  let r = await api(alice, 'POST', '/api/documents', fileForm(SECRET, 'payroll.txt'));
  check('Alice uploads a document', r.status === 200 && !!r.data.id);
  const id = r.data.id;

  r = await api(alice, 'GET', `/api/documents/${id}/download`);
  check('Owner downloads and gets the original content back', r.status === 200 && r.data === SECRET);

  section('TEST 1: Unauthorized document access');
  r = await api(bob, 'GET', `/api/documents/${id}/download`);
  check('Bob (no permission) is refused', r.status === 404, 'HTTP ' + r.status);

  section('TEST 2: Identifier manipulation');
  r = await api(bob, 'GET', `/api/documents/${crypto.randomUUID()}/download`);
  check('Random/guessed UUID gives same response as a forbidden one', r.status === 404, 'HTTP ' + r.status);
  r = await api(bob, 'GET', '/api/documents/1/download');
  check('Sequential id (1) is rejected', r.status === 404, 'HTTP ' + r.status);
  r = await api(bob, 'GET', "/api/documents/' OR 1=1 --/download");
  check('SQL injection attempt in id is rejected', r.status === 404, 'HTTP ' + r.status);

  section('TEST 3: Storage exposure');
  const files = fs.readdirSync(STORAGE);
  const leaked = files.some((f) => fs.readFileSync(path.join(STORAGE, f)).includes(SECRET));
  check('Plaintext is NOT found in any file inside storage/', !leaked, files.length + ' files scanned');
  const row = db.prepare('SELECT * FROM documents WHERE id=?').get(id);
  check('Database holds only a wrapped (encrypted) key', row.wrapped_dek.length === 64, 'wrapped_dek = ' + row.wrapped_dek.slice(0, 16) + '...');

  section('TEST 4: Document modification outside the app');
  const blobPath = path.join(STORAGE, row.blob_name);
  const original = fs.readFileSync(blobPath);
  const bad = Buffer.from(original); bad[0] ^= 0xff;
  fs.writeFileSync(blobPath, bad);
  r = await api(alice, 'GET', `/api/documents/${id}/download`);
  check('Tampered file is detected and download is blocked', r.status === 409, 'HTTP ' + r.status);
  r = await api(alice, 'GET', `/api/documents/${id}/verify`);
  check('Verify endpoint reports intact = false', r.data.intact === false);
  fs.writeFileSync(blobPath, original);
  r = await api(alice, 'GET', `/api/documents/${id}/verify`);
  check('After restoring the original bytes, verify passes again', r.data.intact === true);

  section('TEST 5: Privilege misuse (viewer tries owner/editor actions)');
  r = await api(alice, 'POST', `/api/documents/${id}/share`, { username: 'bob', role: 'viewer' });
  check('Alice shares the document with Bob as viewer', r.status === 200);
  r = await api(bob, 'GET', `/api/documents/${id}/download`);
  check('Bob (viewer) can read it', r.status === 200 && r.data === SECRET);
  r = await api(bob, 'DELETE', `/api/documents/${id}`);
  check('Viewer cannot delete', r.status === 403, 'HTTP ' + r.status);
  r = await api(bob, 'POST', `/api/documents/${id}/share`, { username: 'admin', role: 'viewer' });
  check('Viewer cannot re-share', r.status === 403, 'HTTP ' + r.status);
  r = await api(bob, 'PUT', `/api/documents/${id}`, fileForm('hacked', 'x.txt'));
  check('Viewer cannot modify content', r.status === 403, 'HTTP ' + r.status);
  r = await api(bob, 'GET', '/api/admin/users');
  check('Normal user cannot reach admin API', r.status === 403, 'HTTP ' + r.status);
  r = await api(admin, 'GET', `/api/documents/${id}/download`);
  check('Admin cannot read Alice\'s document (least privilege)', r.status === 404, 'HTTP ' + r.status);

  section('TEST 6: Permission revocation');
  r = await api(alice, 'GET', `/api/documents/${id}/shares`);
  const bobId = r.data.find((s) => s.username === 'bob').userId;
  r = await api(alice, 'DELETE', `/api/documents/${id}/share/${bobId}`);
  check('Alice revokes Bob', r.status === 200);
  r = await api(bob, 'GET', `/api/documents/${id}/download`);
  check('Bob is refused immediately after revocation', r.status === 404, 'HTTP ' + r.status);
  console.log('NOTE: a copy Bob downloaded BEFORE revocation cannot be taken back (limitation for the report).');

  section('TEST 7: Audit tampering');
  r = await api(admin, 'GET', '/api/admin/audit/verify');
  check('Audit chain is valid before tampering', r.data.valid === true, r.data.entries + ' entries');
  const first = db.prepare('SELECT id, details FROM audit_log ORDER BY id ASC LIMIT 1').get();
  db.prepare('UPDATE audit_log SET details=? WHERE id=?').run('edited by attacker', first.id);
  r = await api(admin, 'GET', '/api/admin/audit/verify');
  check('Edited audit row is detected', r.data.valid === false, 'broken at id ' + r.data.brokenAtId);
  db.prepare('UPDATE audit_log SET details=? WHERE id=?').run(first.details, first.id);
  r = await api(admin, 'GET', '/api/admin/audit/verify');
  check('Chain valid again after restoring the row', r.data.valid === true);

  console.log(`\nRESULT: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('Test crashed:', e.message); process.exit(1); });