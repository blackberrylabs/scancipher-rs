// node-forge and Node crypto key generation, legacy paths.
const forge = require('node-forge');
const crypto = require('node:crypto');

function legacyStreamSeal(payload, key) {
  const cipher = forge.cipher.createCipher('RC4', key);
  cipher.start({ iv: '' });
  cipher.update(forge.util.createBuffer(payload));
  cipher.finish();
  return forge.util.encode64(cipher.output.data);
}

function legacyBlockSeal(payload, key) {
  const cipher = forge.cipher.createCipher('DES-CBC', key);
  cipher.start({ iv: '' });
  cipher.update(forge.util.createBuffer(payload));
  cipher.finish();
  return forge.util.encode64(cipher.output.data);
}

function legacyArchiveSeal(payload, key) {
  const cipher = forge.cipher.createCipher('3DES-CBC', key);
  cipher.start({ iv: '' });
  cipher.update(forge.util.createBuffer(payload));
  cipher.finish();
  return forge.util.encode64(cipher.output.data);
}

function legacyEcbSeal(payload, key) {
  const cipher = forge.cipher.createCipher('AES-ECB', key);
  cipher.start({ iv: '' });
  cipher.update(forge.util.createBuffer(payload));
  cipher.finish();
  return forge.util.encode64(cipher.output.data);
}

function legacyMd5Tag(payload) {
  return forge.md.md5.create().update(payload).digest().toHex();
}

function legacySha1Tag(payload) {
  return forge.md.sha1.create().update(payload).digest().toHex();
}

function legacyTicketKeypair() {
  return forge.pki.rsa.generateKeyPair({ bits: 1024 });
}

function webhookKeypair() {
  return crypto.generateKeyPairSync('ed25519');
}

function deviceAgreement() {
  return crypto.generateKeyPairSync('x25519');
}

function meterSigningKey() {
  return crypto.generateKeyPairSync('dsa');
}

function modernSeal(payload, key, nonce) {
  const cipher = forge.cipher.createCipher('AES-GCM', key);
  cipher.start({ iv: nonce });
  cipher.update(forge.util.createBuffer(payload));
  cipher.finish();
  return forge.util.encode64(cipher.output.data);
}

function modernTag(payload) {
  return forge.md.sha256.create().update(payload).digest().toHex();
}

function modernNonce() {
  return crypto.randomBytes(12);
}
