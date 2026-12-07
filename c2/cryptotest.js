// بوابة توافق: نفس متجه RFC 8439 §2.8.2 عبر OpenSSL في Node.
// التشغيل:  node c2/cryptotest.js    — يجب أن يطبع: cryptotest OK
const crypto = require('crypto');

const key = Buffer.from(Array.from({ length: 32 }, (_, i) => 0x80 + i));
const nonce = Buffer.from('070000004041424344454647', 'hex');
const aad = Buffer.from('50515253c0c1c2c3c4c5c6c7', 'hex');
const pt = Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you " +
  "only one tip for the future, sunscreen would be it.");

const wantCt = Buffer.from(
  'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6' +
  '3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36' +
  '92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc' +
  '3ff4def08e4b7a9de576d26586cec64b6116', 'hex');
const wantTag = Buffer.from('1ae10b594f09e26a7e902ecbd0600691', 'hex');

const c = crypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
c.setAAD(aad);
const ct = Buffer.concat([c.update(pt), c.final()]);
const tag = c.getAuthTag();

if (!ct.equals(wantCt)) { console.log('CT FAIL'); process.exit(1); }
if (!tag.equals(wantTag)) { console.log('TAG FAIL'); process.exit(1); }

const d = crypto.createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
d.setAAD(aad);
d.setAuthTag(tag);
const back = Buffer.concat([d.update(ct), d.final()]);
if (!back.equals(pt)) { console.log('ROUNDTRIP FAIL'); process.exit(1); }

console.log('cryptotest OK');
