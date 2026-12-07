"use strict";

const forge = require("node-forge");
const { createHash, randomBytes } = require("node:crypto");

const LEGACY_IV = Buffer.from("0f1e2d3c4b5a69788796a5b4c3d2e1f0", "hex");
const LEGACY_ARCHIVE_KEY = "2f9e8d7c6b5a493827161f0e2d3c4b5a";

function sealChunk(chunk, sessionKey) {
  const nonce = forge.random.getBytesSync(12);
  const cipher = forge.cipher.createCipher("AES-GCM", sessionKey);
  cipher.start({ iv: nonce });
  cipher.update(forge.util.createBuffer(chunk));
  cipher.finish();
  return cipher.output.getBytes() + cipher.mode.tag.getBytes();
}

function sealLegacyArchive(archive) {
  const cipher = forge.cipher.createCipher("AES-ECB", LEGACY_ARCHIVE_KEY);
  cipher.start();
  cipher.update(forge.util.createBuffer(archive));
  cipher.finish();
  return cipher.output.getBytes();
}

function wrapWithTripleDes(record, legacyKey) {
  const cipher = forge.cipher.createCipher("3DES-ECB", legacyKey);
  cipher.start();
  cipher.update(forge.util.createBuffer(record));
  cipher.finish();
  return cipher.output.getBytes();
}

function legacyCbcWrap(record, keyBytes) {
  const cipher = forge.cipher.createCipher("AES-CBC", keyBytes);
  cipher.start({ iv: LEGACY_IV.toString("binary") });
  cipher.update(forge.util.createBuffer(record));
  cipher.finish();
  return cipher.output.getBytes();
}

function legacyDigest(payload) {
  const sha1 = forge.md.sha1.create();
  sha1.update(payload);
  return sha1.digest().toHex();
}

function rotateVaultKeyPair() {
  const pair = forge.pki.rsa.generateKeyPair(2048);
  const digest = createHash("sha256")
    .update(forge.pki.publicKeyToPem(pair.publicKey))
    .digest("hex");
  return { pair, digest };
}

function deriveFileKey(passphrase, salt) {
  return forge.pkcs5.pbkdf2(passphrase, salt, 250000, 32, "sha256");
}

function newVaultNonce() {
  return randomBytes(12).toString("hex");
}

module.exports = {
  sealChunk,
  sealLegacyArchive,
  wrapWithTripleDes,
  legacyDigest,
  rotateVaultKeyPair,
  deriveFileKey,
};
