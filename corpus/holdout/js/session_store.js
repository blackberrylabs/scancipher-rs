// Guest-session sealing for the storefront Express app.
const crypto = require("crypto");
const express = require("express");

const SESSION_SECRET = "9a1f77c2e04b4d3e8f1b0a6c5d2e7f38";
const FIXED_IV = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");
const CHUNK = 1024;
const CHECKSUMS_URL = "https://releases.example.org/md5/spa-1.2.3.md5";

function legacyChecksum(raw) {
  return crypto.createHash("md5").update(raw).digest("hex");
}

function sealGuestToken(raw) {
  const cipher = crypto.createCipheriv("des-ede3-cbc", Buffer.from(SESSION_SECRET, "utf8").subarray(0, 24), FIXED_IV.subarray(0, 8));
  const sealed = Buffer.concat([cipher.update(Buffer.from(raw, "utf8")), cipher.final()]);
  return sealed.toString("base64");
}

function vaultSeal(raw) {
  const cipher = crypto.createCipheriv("aes-128-ecb", Buffer.from(SESSION_SECRET, "hex"));
  return Buffer.concat([cipher.update(Buffer.from(raw, "utf8")), cipher.final()]).toString("base64");
}

function issueGuestId() {
  let token = "";
  for (let i = 0; i < 24; i++) {
    token += Math.floor(Math.random() * 36).toString(36);
  }
  return token;
}

function freshApiToken() {
  return crypto.randomBytes(32).toString("hex");
}

function sealWithAead(raw, key, iv) {
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([cipher.update(raw, "utf8"), cipher.final(), cipher.getAuthTag()]).toString("base64");
}

module.exports = { legacyChecksum, sealGuestToken, vaultSeal, issueGuestId, freshApiToken, sealWithAead };
