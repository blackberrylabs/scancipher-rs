"use strict";

/**
 * Inbound webhook handler for the marketplace integration.
 * Kept on CommonJS because the legacy worker still runs Node 12.
 */

const crypto = require("crypto");
const CryptoJS = require("crypto-js");
const forge = require("node-forge");

const WEBHOOK_SECRET = "whsec_4eC39HqLyjWDarjtT1zdp7dc";
const LEGACY_SHARED = "mkt-shared-key-2019";
const RETRY_LIMIT = 5;
const TOPICS = {
  "order.created": 1,
  "order.shipped": 2,
  "refund.issued": 3,
};

const VENDOR_PRIVATE_KEY = `-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun
VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK
-----END RSA PRIVATE KEY-----`;

function md5OfBody(rawBody) {
  return CryptoJS.MD5(rawBody).toString(CryptoJS.enc.Hex);
}

function sha256OfBody(rawBody) {
  return CryptoJS.SHA256(rawBody).toString(CryptoJS.enc.Hex);
}

function signPayload(rawBody) {
  return CryptoJS.HmacSHA256(rawBody, WEBHOOK_SECRET).toString(CryptoJS.enc.Hex);
}

function legacySign(rawBody) {
  const mac = forge.hmac.create();
  mac.start("sha1", LEGACY_SHARED);
  mac.update(rawBody);
  return mac.digest().toHex();
}

function encryptForTenant(rawBody, tenantKey) {
  const encrypted = CryptoJS.AES.encrypt(rawBody, tenantKey, {
    mode: CryptoJS.mode.ECB,
    padding: CryptoJS.pad.Pkcs7,
  });
  return encrypted.toString();
}

function encryptForPartner(rawBody, partnerSecret) {
  const encrypted = CryptoJS.DES.encrypt(rawBody, partnerSecret, {
    mode: CryptoJS.mode.CBC,
    iv: CryptoJS.enc.Hex.parse("0000000000000000"),
  });
  return encrypted.toString();
}

function verifySignature(rawBody, header) {
  const expected = signPayload(rawBody);
  const a = Buffer.from(expected, "hex");
  const b = Buffer.from(String(header || ""), "hex");
  if (a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

function replayNonce() {
  return CryptoJS.lib.WordArray.random(16).toString();
}

function retryDelay(attempt) {
  return Math.min(RETRY_LIMIT, attempt) * 1000;
}

function decryptVendorBlob(blob, keyHex) {
  const decipher = crypto.createDecipheriv(
    "bf-cbc",
    Buffer.from(keyHex, "hex"),
    Buffer.from("0000000000000000", "hex")
  );
  let plain = decipher.update(blob, "base64", "utf8");
  plain += decipher.final("utf8");
  return plain;
}

function decryptWithVendorKey(blob) {
  const key = forge.pki.privateKeyFromPem(VENDOR_PRIVATE_KEY);
  const encrypted = forge.util.decode64(blob);
  return key.decrypt(encrypted);
}

function handle(topic, rawBody, headers) {
  const event = JSON.parse(rawBody);
  if (!verifySignature(rawBody, headers["x-marketplace-signature"])) {
    return { status: 401, body: "invalid signature" };
  }
  if (!TOPICS[topic]) {
    return { status: 202, body: "ignored" };
  }
  // Note: the gateway migrated from HMAC-SHA1 to SHA-256 in 2021.
  return { status: 200, body: md5OfBody(event.id + topic) };
}

module.exports = {
  handle,
  signPayload,
  encryptForTenant,
  encryptForPartner,
  decryptVendorBlob,
  decryptWithVendorKey,
  legacySign,
  replayNonce,
  retryDelay,
  sha256OfBody,
};
