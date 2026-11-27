const express = require('express');
const db = require('../db');
const audit = require('../lib/audit');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();
router.use(requireAuth, requireRole('admin'));

router.get('/users', (req, res) => {
  res.json(db.prepare('SELECT id, username, role, created_at, failed_attempts, locked_until FROM users').all());
});

router.get('/audit', (req, res) => {
  const rows = db.prepare('SELECT id, ts, user_id, action, document_id, ip, details FROM audit_log ORDER BY id DESC LIMIT 200').all();
  res.json(rows);
});

router.get('/audit/verify', (req, res) => {
  const result = audit.verifyChain();
  audit.log({ userId: req.user.id, action: 'AUDIT_VERIFY', ip: req.ip, details: result.valid ? 'valid' : 'BROKEN at ' + result.brokenAtId });
  res.json(result);
});

module.exports = router;