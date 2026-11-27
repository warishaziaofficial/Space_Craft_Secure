const express = require('express');
const crypto = require('crypto');
const db = require('../db');
const audit = require('../lib/audit');
const { hashPassword, verifyPassword } = require('../lib/passwords');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();
const DUMMY_HASH = hashPassword('dummy-password'); // equalizes timing for unknown users
const SESSION_MS = 60 * 60 * 1000; // 1 hour

router.post('/register', (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || !/^[a-zA-Z0-9_]{3,30}$/.test(username))
    return res.status(400).json({ error: 'Username: 3-30 letters, digits or _' });
  if (typeof password !== 'string' || password.length < 10)
    return res.status(400).json({ error: 'Password must be at least 10 characters' });

  try {
    // role is ALWAYS 'user' here. Never trust a role sent by the client.
    const info = db.prepare('INSERT INTO users (username, password_hash) VALUES (?,?)')
      .run(username, hashPassword(password));
    audit.log({ userId: info.lastInsertRowid, action: 'REGISTER', ip: req.ip });
    res.json({ ok: true });
  } catch (e) {
    res.status(409).json({ error: 'Username already taken' });
  }
});

router.post('/login', (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string')
    return res.status(400).json({ error: 'Invalid input' });

  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

  if (user && user.locked_until > Date.now()) {
    audit.log({ userId: user.id, action: 'LOGIN_BLOCKED_LOCKED', ip: req.ip });
    return res.status(423).json({ error: 'Account temporarily locked. Try later.' });
  }

  const ok = verifyPassword(password, user ? user.password_hash : DUMMY_HASH) && !!user;

  if (!ok) {
    if (user) {
      const attempts = user.failed_attempts + 1;
      const lockUntil = attempts >= 5 ? Date.now() + 15 * 60 * 1000 : 0;
      db.prepare('UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?')
        .run(attempts >= 5 ? 0 : attempts, lockUntil, user.id);
    }
    audit.log({ userId: user ? user.id : null, action: 'LOGIN_FAILED', ip: req.ip,
                details: user ? '' : 'unknown username' });
    return res.status(401).json({ error: 'Invalid username or password' }); // same message always
  }

  db.prepare('UPDATE users SET failed_attempts=0, locked_until=0 WHERE id=?').run(user.id);

  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  db.prepare('INSERT INTO sessions (token_hash,user_id,expires_at) VALUES (?,?,?)')
    .run(tokenHash, user.id, Date.now() + SESSION_MS);

  res.cookie('sid', token, {
    httpOnly: true,       // JavaScript cannot read it (XSS protection)
    sameSite: 'strict',   // blocks cross-site requests (CSRF protection)
    secure: false,        // set true when using HTTPS
    maxAge: SESSION_MS
  });
  audit.log({ userId: user.id, action: 'LOGIN_SUCCESS', ip: req.ip });
  res.json({ ok: true, username: user.username, role: user.role });
});

router.post('/logout', requireAuth, (req, res) => {
  const tokenHash = crypto.createHash('sha256').update(req.cookies.sid).digest('hex');
  db.prepare('DELETE FROM sessions WHERE token_hash=?').run(tokenHash);
  res.clearCookie('sid');
  audit.log({ userId: req.user.id, action: 'LOGOUT', ip: req.ip });
  res.json({ ok: true });
});

router.get('/me', requireAuth, (req, res) => res.json(req.user));

module.exports = router;