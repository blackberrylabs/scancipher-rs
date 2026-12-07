"use strict";

const crypto = require("node:crypto");

const WEBHOOK_SIGNING_KEY = "whsec_7Kd9Px2mQv8Lt4Rn6Bz1Cf5Yh3Jw0Ge";

function signWebhook(rawBody) {
  const mac = crypto.createHmac("sha256", WEBHOOK_SIGNING_KEY).update(rawBody).digest("hex");
  return `sha256=${mac}`;
}

async function rotateWebhookKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const legacyPair = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
  const exported = publicKey.export({ type: "spki", format: "pem" });
  await fetch("https://hooks.example.com/keys", {
    method: "POST",
    body: exported,
  });
  return { privateKey, legacyPair };
}

async function establishPqcChannel(peerKeyBytes) {
  const { MLKEM768 } = await import("crystals-kyber-js");
  const kem = new MLKEM768();
  const [ciphertext, sharedSecret] = kem.encapsulation(peerKeyBytes);
  return { ciphertext, sharedSecret };
}

function verifyDelivery(rawBody, signature, timestamp) {
  const envKey = process.env.WEBHOOK_SIGNING_KEY ?? "";
  const expected = crypto.createHmac("sha256", envKey).update(`${timestamp}.${rawBody}`).digest("hex");
  return crypto.timingSafeEqual(Buffer.from(expected, "hex"), Buffer.from(signature, "hex"));
}

function deliveryNonce() {
  return crypto.randomBytes(16).toString("hex");
}

module.exports = { signWebhook, rotateWebhookKeys, establishPqcChannel, verifyDelivery };
