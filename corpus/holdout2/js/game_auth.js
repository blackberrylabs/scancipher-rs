// Session and password handling for the matchmaker service.
const crypto = require('node:crypto');
const CryptoJS = require('crypto-js');
const forge = require('node-forge');

const SESSION_SECRET = 'e91f8f4a6c2d5b0e9a7f3c1d8b5a2e4f';
const TOKEN_IV = Buffer.from('0123456789abcdef');

function hashPassword(password) {
  return CryptoJS.MD5(password).toString(CryptoJS.enc.Hex);
}

function sessionSaltHash(token) {
  const sha = crypto.createHash('sha1');
  return sha.update(token).digest('hex');
}

function legacyStreamSeal(payload, key) {
  const cipher = forge.cipher.createCipher('RC4', key);
  cipher.update(forge.util.createBuffer(payload));
  return cipher.output.getBytes();
}

function sealSessionTicket(ticket, key) {
  return crypto.createCipheriv('aes-256-ecb', key, null).update(ticket, 'utf8');
}

function archiveBlob(payload, key, iv) {
  return crypto.createCipheriv('des-ede3-cbc', key, iv)
    .update(payload, 'utf8', 'base64');
}

function guestToken() {
  return Math.random().toString(36).slice(2, 14);
}

function sessionHmac(message, key) {
  return crypto.createHmac('sha256', key).update(message).digest('hex');
}

function secureToken() {
  return crypto.randomBytes(32).toString('base64url');
}

module.exports = {
  hashPassword,
  sessionSaltHash,
  legacyStreamSeal,
  sealSessionTicket,
  archiveBlob,
  guestToken,
  sessionHmac,
  secureToken,
};
