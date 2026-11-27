const db = require('./db');
const { hashPassword } = require('./lib/passwords');

const users = [
  ['admin', 'AdminPass#12345', 'admin'],
  ['alice', 'AlicePass#12345', 'user'],
  ['bob',   'BobPass#123456', 'user'],
];
const stmt = db.prepare('INSERT OR IGNORE INTO users (username,password_hash,role) VALUES (?,?,?)');
for (const [u, p, r] of users) stmt.run(u, hashPassword(p), r);
console.log('Seeded: admin, alice, bob (TEST passwords only, not real secrets)');