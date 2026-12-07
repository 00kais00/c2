const crypto = require('crypto');
const { PSK } = require('./psk');

/* الإثبات: HMAC-SHA256 على الرسالة الكاملة (76 بايت) — مطابق لـ bot.c */
function proof(msg) {
  return crypto.createHmac('sha256', PSK).update(msg).digest().subarray(0, 28);
}

function hkdf(ikm, salt, info, len = 32) {
  const s = salt.length
    ? crypto.createHash('sha256').update(salt).digest()
    : Buffer.alloc(32);
  const prk = crypto.createHmac('sha256', s).update(ikm).digest();
  return crypto.createHmac('sha256', prk).update(info)
    .update(Buffer.from([1])).digest().subarray(0, len);
}

function nonce(ctr, dir) {
  const n = Buffer.alloc(12);
  n.writeBigUInt64LE(BigInt(ctr), 0);
  n[8] = dir;
  return n;
}

/* رأس الإطار: 0xAA + طول LE32 */
function frame(ct) {
  const h = Buffer.alloc(5);
  h[0] = 0xAA;
  h.writeUInt32LE(ct.length, 1);
  return Buffer.concat([h, ct]);
}

/* يُرجع النص المشفّر + tag فقط (بلا رأس) — server.js يبني الرأس */
function seal(key, ctr, dir, plain) {
  const n = nonce(ctr, dir);
  const c = crypto.createCipheriv('chacha20-poly1305', key, n, { authTagLength: 16 });
  return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
}

function open(key, ctr, dir, buf) {
  if (buf.length < 17) return null;
  const n = nonce(ctr, dir);
  const tag = buf.subarray(buf.length - 16);
  const ct = buf.subarray(0, buf.length - 16);
  const d = crypto.createDecipheriv('chacha20-poly1305', key, n, { authTagLength: 16 });
  d.setAuthTag(tag);
  try { return Buffer.concat([d.update(ct), d.final()]); } catch { return null; }
}

module.exports = { proof, hkdf, seal, open, frame, nonce };
