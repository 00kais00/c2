module.exports = {
  PORT: parseInt(process.env.PORT) || 5000,
  BOT_PORT: parseInt(process.env.BOT_PORT) || 5001,
  C_PORT: parseInt(process.env.C_PORT) || 52777,
  API: process.env.API_TOKEN || 'admin-token-changeme',
  PUB: process.env.PUB_IP || '127.0.0.1'
};
