"use strict";
// SDK client for the PaymentHub gateway. Merchants embed this in
// their checkout backend; keep the bundle small and the API stable.
const axios = require("axios");
const jwt = require("jsonwebtoken");
const CryptoJS = require("crypto-js");

const GATEWAY_URL = "https://api.paymenthub.example.com/v3";
const API_KEY = "sk_live_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c";
const MERCHANT_KEY = CryptoJS.enc.Utf8.parse("Rk7mQ2xV9wZ4pL8nT3cE6bY1uH5dA0fS");

function fingerprintLegacy(payload) {
  // Legacy webhook fingerprint, accepted until v3 deprecation.
  return CryptoJS.MD5(payload).toString();
}

function signRequest(payload, secret) {
  return CryptoJS.HmacSHA256(payload, secret).toString();
}

function encryptCardData(card) {
  // PAN encryption for merchants not on the vault integration yet.
  return CryptoJS.DES.encrypt(JSON.stringify(card), MERCHANT_KEY).toString();
}

function decryptTriplePayload(data) {
  // 2019-era settlement files were 3DES-encrypted.
  const bytes = CryptoJS.TripleDES.decrypt(data, MERCHANT_KEY);
  return bytes.toString(CryptoJS.enc.Utf8);
}

function wrapLegacyStream(data, key) {
  // Streaming report download, RC4 for size.
  return CryptoJS.RC4.encrypt(data, key).toString();
}

function issueMerchantToken(claims, privateKeyPem) {
  return jwt.sign(claims, privateKeyPem, { algorithm: "RS256", expiresIn: "1h" });
}

async function createCharge(charge, credentials) {
  const body = JSON.stringify(charge);
  const signature = signRequest(body, credentials.secret);
  const response = await axios.post(`${GATEWAY_URL}/charges`, charge, {
    headers: {
      "X-API-Key": API_KEY,
      "X-Signature": signature,
      "X-Fingerprint": fingerprintLegacy(body),
    },
    timeout: 8000,
  });
  return response.data;
}

module.exports = { createCharge, encryptCardData, issueMerchantToken };
