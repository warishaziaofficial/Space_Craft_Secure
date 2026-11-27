require('dotenv').config();
const crypto = require('crypto');

// Master key (KEK). Lives in .env, never in the database or storage folder.
const KEK = Buffer.from(process.env.MASTER_KEY || '', 'hex');
if (KEK.length !== 32) throw new Error('MASTER_KEY must be 64 hex characters (32 bytes)');

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

// Encrypts a document with a fresh random key (DEK), then wraps the DEK with the master key.
// The document id is bound in as "AAD", so a wrapped key or blob cannot be swapped between documents.
function encryptDocument(docId, plain) {
  const aad = Buffer.from(docId);

  const dek = crypto.randomBytes(32);
  const fileIv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', dek, fileIv);
  c.setAAD(aad);
  const blob = Buffer.concat([c.update(plain), c.final()]);
  const fileTag = c.getAuthTag();

  const dekIv = crypto.randomBytes(12);
  const w = crypto.createCipheriv('aes-256-gcm', KEK, dekIv);
  w.setAAD(aad);
  const wrapped = Buffer.concat([w.update(dek), w.final()]);
  const dekTag = w.getAuthTag();

  return {
    blob,
    fileIv: fileIv.toString('hex'),
    fileTag: fileTag.toString('hex'),
    wrappedDek: wrapped.toString('hex'),
    dekIv: dekIv.toString('hex'),
    dekTag: dekTag.toString('hex'),
    sha256: sha256(plain),
  };
}

// Throws an error if ANYTHING was modified (blob, keys, tags, or the hash).
function decryptDocument(doc, blob) {
  const aad = Buffer.from(doc.id);

  const w = crypto.createDecipheriv('aes-256-gcm', KEK, Buffer.from(doc.dek_iv, 'hex'));
  w.setAAD(aad);
  w.setAuthTag(Buffer.from(doc.dek_tag, 'hex'));
  const dek = Buffer.concat([w.update(Buffer.from(doc.wrapped_dek, 'hex')), w.final()]);

  const d = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(doc.file_iv, 'hex'));
  d.setAAD(aad);
  d.setAuthTag(Buffer.from(doc.file_tag, 'hex'));
  const plain = Buffer.concat([d.update(blob), d.final()]);

  if (sha256(plain) !== doc.sha256_plain) throw new Error('SHA-256 mismatch');
  return plain;
}

module.exports = { encryptDocument, decryptDocument };