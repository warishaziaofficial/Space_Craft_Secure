require('dotenv').config();
const crypto = require('crypto');
const db = require('../db');

const KEY = Buffer.from(process.env.AUDIT_KEY, 'hex');

function computeHash(prev, ts, userId, action, documentId, ip, details) {
  const payload = [prev, ts, userId, action, documentId, ip, details].join('|');
  return crypto.createHmac('sha256', KEY).update(payload).digest('hex');
}

// NEVER pass passwords, keys or file contents in `details`
function log({ userId = null, action, documentId = null, ip = null, details = '' }) {
  const last = db.prepare('SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1').get();
  const prev = last ? last.entry_hash : 'GENESIS';
  const ts = new Date().toISOString();
  const hash = computeHash(prev, ts, userId, action, documentId, ip, details);
  db.prepare(`INSERT INTO audit_log (ts,user_id,action,document_id,ip,details,prev_hash,entry_hash)
              VALUES (?,?,?,?,?,?,?,?)`)
    .run(ts, userId, action, documentId, ip, details, prev, hash);
}

// Walks the whole chain; returns where it breaks (if it does)
function verifyChain() {
  const rows = db.prepare('SELECT * FROM audit_log ORDER BY id ASC').all();
  let prev = 'GENESIS';
  for (const r of rows) {
    const expected = computeHash(prev, r.ts, r.user_id, r.action, r.document_id, r.ip, r.details);
    if (r.prev_hash !== prev || r.entry_hash !== expected) {
      return { valid: false, brokenAtId: r.id };
    }
    prev = r.entry_hash;
  }
  return { valid: true, entries: rows.length };
}

module.exports = { log, verifyChain };