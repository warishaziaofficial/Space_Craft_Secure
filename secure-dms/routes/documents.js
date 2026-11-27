const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const db = require('../db');
const audit = require('../lib/audit');
const { encryptDocument, decryptDocument } = require('../lib/crypto');
const { authorize } = require('../lib/access');

const router = express.Router();
const STORAGE = path.join(__dirname, '..', 'storage');
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024, files: 1 } });

const cleanName = (n) => path.basename(String(n || 'file')).slice(0, 200);

function readPlain(doc) {
  const blob = fs.readFileSync(path.join(STORAGE, doc.blob_name));
  return decryptDocument(doc, blob);
}

// ---- UPLOAD ----
router.post('/', upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file received' });

  const id = crypto.randomUUID();
  const enc = encryptDocument(id, req.file.buffer);
  const blobName = crypto.randomUUID() + '.enc';           // random name, reveals nothing
  fs.writeFileSync(path.join(STORAGE, blobName), enc.blob);  // only ciphertext touches the disk

  const name = cleanName(req.file.originalname);
  db.prepare(`INSERT INTO documents
    (id, owner_id, original_name, mime_type, size_bytes, blob_name,
     wrapped_dek, dek_iv, dek_tag, file_iv, file_tag, sha256_plain)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(id, req.user.id, name, req.file.mimetype, req.file.size, blobName,
         enc.wrappedDek, enc.dekIv, enc.dekTag, enc.fileIv, enc.fileTag, enc.sha256);

  audit.log({ userId: req.user.id, action: 'UPLOAD', documentId: id, ip: req.ip, details: name });
  res.json({ id, name, size: req.file.size });
});

// ---- LIST (my documents + documents shared with me) ----
router.get('/', (req, res) => {
  const rows = db.prepare(`
    SELECT d.id, d.original_name AS name, d.size_bytes AS size, d.created_at,
           'owner' AS access, NULL AS expires_at, u.username AS owner
    FROM documents d JOIN users u ON u.id = d.owner_id
    WHERE d.owner_id = ?
    UNION ALL
    SELECT d.id, d.original_name, d.size_bytes, d.created_at,
           p.role, p.expires_at, u.username
    FROM permissions p
    JOIN documents d ON d.id = p.document_id
    JOIN users u ON u.id = d.owner_id
    WHERE p.user_id = ? AND (p.expires_at IS NULL OR p.expires_at > ?)
    ORDER BY created_at DESC`).all(req.user.id, req.user.id, Date.now());
  res.json(rows);
});

// ---- DOWNLOAD (decrypts + verifies integrity) ----
router.get('/:id/download', authorize('read'), (req, res) => {
  let plain;
  try {
    plain = readPlain(req.doc);
  } catch (e) {
    audit.log({ userId: req.user.id, action: 'INTEGRITY_FAILURE', documentId: req.doc.id,
                ip: req.ip, details: 'download blocked: ' + e.message });
    return res.status(409).json({ error: 'Integrity check failed. This document was modified or is corrupted.' });
  }
  audit.log({ userId: req.user.id, action: 'DOWNLOAD', documentId: req.doc.id, ip: req.ip, details: req.level });
  res.attachment(req.doc.original_name);
  res.setHeader('Content-Type', 'application/octet-stream'); // never let the browser render it
  res.setHeader('Cache-Control', 'no-store');                // no cached copies
  res.send(plain);
});

// ---- VERIFY (check integrity without downloading) ----
router.get('/:id/verify', authorize('read'), (req, res) => {
  try {
    readPlain(req.doc);
    audit.log({ userId: req.user.id, action: 'VERIFY_OK', documentId: req.doc.id, ip: req.ip });
    res.json({ intact: true });
  } catch (e) {
    audit.log({ userId: req.user.id, action: 'INTEGRITY_FAILURE', documentId: req.doc.id,
                ip: req.ip, details: 'verify: ' + e.message });
    res.json({ intact: false });
  }
});

// ---- UPDATE (replace content; owner or editor) ----
router.put('/:id', authorize('update'), upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file received' });
  const enc = encryptDocument(req.doc.id, req.file.buffer);   // brand-new key every time
  const newBlob = crypto.randomUUID() + '.enc';
  fs.writeFileSync(path.join(STORAGE, newBlob), enc.blob);

  db.prepare(`UPDATE documents SET blob_name=?, size_bytes=?, wrapped_dek=?, dek_iv=?, dek_tag=?,
              file_iv=?, file_tag=?, sha256_plain=? WHERE id=?`)
    .run(newBlob, req.file.size, enc.wrappedDek, enc.dekIv, enc.dekTag, enc.fileIv, enc.fileTag, enc.sha256, req.doc.id);
  try { fs.unlinkSync(path.join(STORAGE, req.doc.blob_name)); } catch (e) {}

  audit.log({ userId: req.user.id, action: 'UPDATE', documentId: req.doc.id, ip: req.ip, details: req.level });
  res.json({ ok: true });
});

// ---- DELETE (owner only) ----
router.delete('/:id', authorize('delete'), (req, res) => {
  try { fs.unlinkSync(path.join(STORAGE, req.doc.blob_name)); } catch (e) {}
  db.prepare('DELETE FROM documents WHERE id = ?').run(req.doc.id);   // permissions removed by CASCADE
  audit.log({ userId: req.user.id, action: 'DELETE', documentId: req.doc.id, ip: req.ip, details: req.doc.original_name });
  res.json({ ok: true });
});

// ---- SHARE (owner only) ----
router.post('/:id/share', authorize('share'), (req, res) => {
  const { username, role, hours } = req.body || {};
  if (!['editor', 'viewer'].includes(role)) return res.status(400).json({ error: 'role must be editor or viewer' });

  let expires = null;
  if (hours !== undefined && hours !== null && hours !== '') {
    const h = Number(hours);
    if (!(h > 0 && h <= 8760)) return res.status(400).json({ error: 'hours must be between 0 and 8760' });
    expires = Date.now() + h * 3600 * 1000;
  }

  const target = db.prepare('SELECT id FROM users WHERE username = ?').get(String(username));
  if (!target) return res.status(404).json({ error: 'User not found' });
  if (target.id === req.user.id) return res.status(400).json({ error: 'You already own this document' });

  db.prepare(`INSERT INTO permissions (document_id, user_id, role, expires_at, granted_by)
              VALUES (?,?,?,?,?)
              ON CONFLICT(document_id, user_id)
              DO UPDATE SET role=excluded.role, expires_at=excluded.expires_at, granted_by=excluded.granted_by`)
    .run(req.doc.id, target.id, role, expires, req.user.id);

  audit.log({ userId: req.user.id, action: 'SHARE', documentId: req.doc.id, ip: req.ip,
              details: `to user ${target.id} as ${role}${expires ? ' until ' + new Date(expires).toISOString() : ''}` });
  res.json({ ok: true });
});

// ---- LIST WHO HAS ACCESS (owner only) ----
router.get('/:id/shares', authorize('share'), (req, res) => {
  const rows = db.prepare(`SELECT p.user_id AS userId, u.username, p.role, p.expires_at
                           FROM permissions p JOIN users u ON u.id = p.user_id
                           WHERE p.document_id = ?`).all(req.doc.id);
  res.json(rows);
});

// ---- REVOKE (owner only; effective immediately) ----
router.delete('/:id/share/:userId', authorize('share'), (req, res) => {
  const info = db.prepare('DELETE FROM permissions WHERE document_id = ? AND user_id = ?')
    .run(req.doc.id, Number(req.params.userId));
  if (info.changes === 0) return res.status(404).json({ error: 'No such permission' });
  audit.log({ userId: req.user.id, action: 'REVOKE', documentId: req.doc.id, ip: req.ip,
              details: `from user ${Number(req.params.userId)}` });
  res.json({ ok: true });
});

module.exports = router;