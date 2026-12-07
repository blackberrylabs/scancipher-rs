"use strict";
// Legacy client SDK: the 2019 checkout bundle still ships CryptoJS.

const CARD_KEY = CryptoJS.enc.Utf8.parse("Rk7mQ2xV9wZ4pL8nT3cE6bY1uH5dA0fS");

function fingerprintLegacy(payload) {
  return CryptoJS.MD5(payload).toString();
}

function tagLegacy(payload, secret) {
  return CryptoJS.HmacMD5(payload, secret).toString();
}

function macLegacy(payload, secret) {
  return CryptoJS.HmacSHA1(payload, secret).toString();
}

function hashLegacy(payload) {
  return CryptoJS.SHA1(payload).toString();
}

function encryptCardData(card) {
  return CryptoJS.DES.encrypt(JSON.stringify(card), CARD_KEY).toString();
}

function wrapLegacyStream(data, key) {
  return CryptoJS.RC4.encrypt(data, key).toString();
}

function wrapDropStream(data, key) {
  return CryptoJS.RC4Drop.encrypt(data, key).toString();
}

function decryptSettlement(data, key) {
  return CryptoJS.TripleDES.decrypt(data, key).toString(CryptoJS.enc.Utf8);
}

function decryptArchiveBlob(data, key) {
  // The 2019 blobs were sealed in ECB.
  return CryptoJS.DES.decrypt(data, key, { mode: CryptoJS.mode.ECB }).toString();
}

function encryptModern(data, key) {
  return CryptoJS.AES.encrypt(data, key).toString();
}

function tagModern(payload, secret) {
  return CryptoJS.HmacSHA256(payload, secret).toString();
}

function hashModern(payload) {
  return CryptoJS.SHA256(payload).toString();
}
