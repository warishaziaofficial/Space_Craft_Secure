const crypto = require('crypto');
const db = require('../db');
const audit = require('../lib/audit');

function requireAuth(req, res, next) {
  const token = req.cookies.sid;
  if (!token) return res.status(401).json({ error: 'Not logged in' });

  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const row = db.prepare(`
    SELECT u.id, u.username, u.role, s.expires_at
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?`).get(tokenHash);

  if (!row || row.expires_at < Date.now()) {
    return res.status(401).json({ error: 'Session expired' });
  }
  req.user = { id: row.id, username: row.username, role: row.role };
  next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      audit.log({ userId: req.user.id, action: 'PRIVILEGE_DENIED', ip: req.ip,
                  details: `${req.method} ${req.originalUrl}` });
      return res.status(403).json({ error: 'Forbidden' });
    }
    next();
  };
}

module.exports = { requireAuth, requireRole };