// Systematic crypto API matrix: Node crypto, CryptoJS and forge.
'use strict';
const crypto = require('crypto');

function legacyChecksum(data) {
  return crypto.createHash('md5').update(data).digest('hex');
}
function legacyFingerprint(data) {
  return crypto.createHash('sha1').update(data).digest('hex');
}
function legacyMac(key, data) {
  return crypto.createHmac('md5', key).update(data).digest('hex');
}
function legacyMac2(key, data) {
  return crypto.createHmac('sha1', key).update(data).digest('hex');
}
function legacyBlock(key, data) {
  return crypto.createCipheriv('des-cbc', key, key).final();
}
function legacyStream(key, data) {
  return crypto.createCipheriv('rc4', key).update(data);
}
function cryptoJsDigest(data) {
  return CryptoJS.MD5(data).toString();
}
function cryptoJsMac(data, key) {
  return CryptoJS.HmacSHA1(data, key).toString();
}
function cryptoJsDes(data, key) {
  return CryptoJS.DES.encrypt(data, key).toString();
}
function checksum(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}
function mac(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest('hex');
}
function exportBundle(key, data) {
  return crypto.createCipheriv('des-ede3-cbc', key, key.slice(0, 8)).final();
}
function legacyArchive(key, data) {
  return crypto.createCipheriv('bf-cbc', key, key.slice(0, 8)).final();
}
function seal(key, data) {
  return crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12));
}
const { createDiffieHellman } = require('crypto');
function legacyExchange() {
  return createDiffieHellman(1024);
}
function legacyKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
  return { publicKey, privateKey };
}
function modernKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  return { publicKey, privateKey };
}
function legacyHeader(key, data) {
  return crypto.createCipheriv('aes-128-ecb', key, null).update(data);
}
function fixedNonce(key, data) {
  return crypto.createCipheriv('aes-256-gcm', key, Buffer.alloc(12, 0)).update(data);
}
function literalIv(key, data) {
  return crypto.createCipheriv('aes-256-cbc', key, Buffer.from('0123456789abcdef')).update(data);
}
function keyDerivedIv(key, data) {
  return crypto.createDecipheriv('des-cbc', key, key.slice(0, 8)).update(data);
}
function setterIv(key, data) {
  const cipher = crypto.createCipheriv('aes-256-cbc', key);
  cipher.iv = sessionKey.slice(0, 16);
  return cipher.update(data);
}
function multilineIv(key, data) {
  const cipher = crypto.createCipheriv(
    'aes-256-cbc',
    key,
    Buffer.from('0123456789abcdef')
  );
  return cipher.update(data);
}
function gcm(key, data) {
  return crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12)).update(data);
}
function legacyOtp() {
  return Math.random();
}
function traceRng(seed: number) {
  return function () {
    seed |= 0; seed = (seed + 0x6D2B79F5) | 0;
    return seed;
  };
}
const jitter = mulberry32(0x9e3779b9);
function fixture() {
  const rng = seedrandom('fixed-seed');
  return rng();
}
function token() {
  return crypto.randomBytes(32).toString('hex');
}
function browserSalt() {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return salt;
}
async function wrapKey(key, data) {
  return crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, data);
}
async function deviceSign(key, data) {
  return crypto.subtle.sign({ name: 'ECDSA' }, key, data);
}
const options = {
  alg: 'ES256',
};
const verifyOptions = {
  algorithms: ['RS256'],
};
const { Kem } = require('liboqs-node');
function manifestSign(msg) {
  const falcon = new Falcon(512);
  return falcon.sign(msg);
}
import { Kyber768 } from 'kyber-js';
console.log("ml-kem handshake recorded for the audit trail")
// TODO: drop the sha1 digest helper from the legacy bridge
