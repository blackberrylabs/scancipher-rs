"use strict";

const crypto = require("crypto");

function encryptCardNumber(cardNumber, key) {
  const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
  return Buffer.concat([cipher.update(cardNumber), cipher.final()]);
}

function legacyEncrypt(data, key) {
  const iv = Buffer.from("0123456789abcdef", "utf8");
  const cipher = crypto.createCipheriv("des-cbc", key, iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

function streamEncrypt(data, key) {
  const cipher = crypto.createCipheriv("rc4", key);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

function tripleEncrypt(data, key) {
  const iv = Buffer.from("initvect", "utf8");
  const cipher = crypto.createCipheriv("des-ede3-cbc", key, iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

function sealPayload(plaintext, key) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

function blowfishEncrypt(data, key) {
  const cipher = crypto.createCipheriv("bf-cbc", key, Buffer.from("iv8bytes", "utf8"));
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

module.exports = { encryptCardNumber, legacyEncrypt, streamEncrypt, tripleEncrypt, sealPayload, blowfishEncrypt };
