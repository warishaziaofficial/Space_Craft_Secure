const db = require('../db');
const audit = require('./audit');

const UUID = /^[0-9a-f-]{36}$/i;

// What each access level may do
const CAN = {
  read:   ['owner', 'editor', 'viewer'],
  update: ['owner', 'editor'],
  share:  ['owner'],
  delete: ['owner'],
};

// Looks up the user's access level for a document (checked in the database on EVERY request)
function getAccess(userId, docId) {
  if (typeof docId !== 'string' || !UUID.test(docId)) return { doc: null, level: null };
  const doc = db.prepare('SELECT * FROM documents WHERE id = ?').get(docId);
  if (!doc) return { doc: null, level: null };
  if (doc.owner_id === userId) return { doc, level: 'owner' };

  const p = db.prepare('SELECT role, expires_at FROM permissions WHERE document_id = ? AND user_id = ?')
    .get(docId, userId);
  if (p && (p.expires_at === null || p.expires_at > Date.now())) return { doc, level: p.role };
  return { doc, level: null };
}

// Express middleware: authorize('read') etc.
function authorize(action) {
  return (req, res, next) => {
    const { doc, level } = getAccess(req.user.id, req.params.id);

    if (!level) {
      // 404 (not 403), so attackers cannot learn which document ids exist
      audit.log({ userId: req.user.id, action: 'ACCESS_DENIED', documentId: doc ? doc.id : null,
                  ip: req.ip, details: `${req.method} ${action}` });
      return res.status(404).json({ error: 'Document not found' });
    }
    if (!CAN[action].includes(level)) {
      audit.log({ userId: req.user.id, action: 'PRIVILEGE_DENIED', documentId: doc.id,
                  ip: req.ip, details: `${action} attempted as ${level}` });
      return res.status(403).json({ error: 'You do not have permission for this action' });
    }
    req.doc = doc;
    req.level = level;
    next();
  };
}

module.exports = { getAccess, authorize };