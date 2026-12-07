// API token issuance for the arcade cabinet backend.
const crypto = require('node:crypto');
const forge = require('node-forge');

const ARCADE_SIGNING_KEY = 'c4f1e9a7d3b5f2c8e6a0d4b1f7c3e9a5';
const GCM_NONCE = Buffer.from('a76f04e21b9c3d5811223344');

function forgeSeal(payload, key) {
  const cipher = forge.cipher.createCipher('AES-ECB', key);
  cipher.start({ iv: '' });
  cipher.update(forge.util.createBuffer(payload));
  cipher.finish();
  return forge.util.encode64(cipher.output.data);
}

function legacyConfigBlob(payload, key) {
  return crypto.createCipheriv('bf-cbc', key, Buffer.alloc(8))
    .update(payload, 'utf8', 'hex');
}

function legacyPlayerKeypair() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
}

function legacyConsoleKeypair() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'secp112r1' });
}

function apiKeypair() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function webhookKeypair() {
  return crypto.generateKeyPairSync('ed25519');
}

function checkRsaStrength(modulusLength) {
  if (modulusLength < 2048) throw new Error('RSA key too small for cabinet tokens');
}

function tokenCipher(key, nonce) {
  return crypto.createCipheriv('aes-256-gcm', key, nonce);
}

module.exports = {
  forgeSeal,
  legacyConfigBlob,
  legacyPlayerKeypair,
  legacyConsoleKeypair,
  apiKeypair,
  webhookKeypair,
  tokenCipher,
};
