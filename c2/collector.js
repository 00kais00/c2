const dgram = require('dgram');
const db = require('./db');
const { C_PORT } = require('./consts');

const s = dgram.createSocket('udp4');
s.on('message', (m, ri) => {
  const x = m.toString('latin1').trim();
  if (!x.startsWith('V4 ')) return;
  const t = x.slice(3, 35);
  if (!/^[a-f0-9]{32}$/.test(t)) return;
  try {
    db.prepare(`UPDATE tried SET canary_ip=?, canary_ts=?, verdict='rce',
                trust=MIN(100,trust+10)
                WHERE canary=? AND canary_ts IS NULL`).run(ri.address, Date.now(), t);
  } catch { }
});
s.on('error', () => { });
s.bind(C_PORT, () => console.log(`[collector] udp :${C_PORT}`));
module.exports = s;
