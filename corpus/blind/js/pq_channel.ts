// Background worker: builds the PQC channel material for the relay
// fleet and rewraps the current x25519 handshakes for telemetry.
import { createHash, generateKeyPairSync, hkdfSync, randomBytes } from "node:crypto";
import { ml_kem512, ml_kem768, ml_dsa65 } from "@noble/post-quantum";

const CHANNEL_LOG = "pq-channel";
const KDF_INFO = "relay-fleet-2025-kem";

function buildKemChannel() {
  // KEM key material for the relay handshake, ML-KEM-768.
  const seed = randomBytes(64);
  const recipient = ml_kem768.keygen(seed);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(recipient.publicKey);
  return { recipient, cipherText, sharedSecret };
}

function buildLowTierKemChannel() {
  // Constrained relay tier, ML-KEM-512 for the handshake.
  const seed = randomBytes(64);
  const recipient = ml_kem512.keygen(seed);
  const { cipherText, sharedSecret } = ml_kem512.encapsulate(recipient.publicKey);
  return { recipient, cipherText, sharedSecret };
}

function buildFleetIdentity() {
  // Fleet identity signature key, ML-DSA-65.
  const seed = randomBytes(96);
  const identity = ml_dsa65.keygen(seed);
  return identity;
}

function buildLegacyHandshake() {
  // Telemetry path still on x25519 until the relays upgrade.
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  return { publicKey, privateKey };
}

function deriveChannelKey(sharedSecret: Uint8Array): Buffer {
  return hkdfSync("sha256", sharedSecret, new Uint8Array(32), Buffer.from(KDF_INFO), 32);
}

function telemetryHash(payload: Uint8Array): string {
  return createHash("sha256").update(payload).digest("hex");
}

async function rotate(rounds: number) {
  for (let i = 0; i < rounds; i += 1) {
    const { sharedSecret } = buildKemChannel();
    const key = deriveChannelKey(sharedSecret);
    process.stdout.write(`${CHANNEL_LOG}: rotated key ${telemetryHash(key).slice(0, 8)}\n`);
  }
}

rotate(3);
