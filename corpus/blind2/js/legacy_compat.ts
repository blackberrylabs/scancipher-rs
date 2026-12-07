import {
  createDecipheriv,
  createHash,
  createHmac,
  createDiffieHellman,
  generateKeyPairSync,
  randomBytes,
} from "node:crypto";

interface LegacyRow {
  id: string;
  payload: Buffer;
}

const LEGACY_IV = Buffer.from("a1b2c3d4e5f60718", "hex");
const LEGACY_HMAC_KEY = Buffer.from("e19a3f7c5b2d8e40f6a1c3b9d7e5f201", "hex");

export function legacyRowChecksum(row: LegacyRow): string {
  return createHash("sha1").update(row.payload).digest("hex");
}

export function legacyRowMac(row: LegacyRow): string {
  return createHmac("sha256", LEGACY_HMAC_KEY).update(row.id).digest("hex");
}

export function decryptLegacyStream(chunk: Buffer, key: Buffer): Buffer {
  const decipher = createDecipheriv("rc4", key);
  return Buffer.concat([decipher.update(chunk), decipher.final()]);
}

export function decryptTripleDesChunk(chunk: Buffer, key: Buffer): Buffer {
  const decipher = createDecipheriv("des-ede3-cbc", key, LEGACY_IV);
  return Buffer.concat([decipher.update(chunk), decipher.final()]);
}

export function decryptAesEcb(chunk: Buffer, key: Buffer): Buffer {
  const decipher = createDecipheriv("aes-128-ecb", key, null);
  return Buffer.concat([decipher.update(chunk), decipher.final()]);
}

export function legacyDiffieHellman(): string {
  const dh = createDiffieHellman(1024);
  const publicKey = dh.generateKeys();
  return publicKey.toString("base64");
}

export function modernKexCertificate() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return { publicKey, privateKey };
}

export function stableSalt(): Buffer {
  return randomBytes(16);
}

export function checksum(payload: Buffer): string {
  return createHash("sha256").update(payload).digest("hex");
}

export function legacySessionId(): string {
  return Math.random().toString(36).substring(2, 10);
}
