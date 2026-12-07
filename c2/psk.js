const RAW = 'V4-K3Y-CHANGEME-0123456789abcdef';
const PSK = Buffer.from(RAW.padEnd(32, '\0')).subarray(0, 32);
module.exports = { RAW, PSK, OBF_XOR: 0x5A };
