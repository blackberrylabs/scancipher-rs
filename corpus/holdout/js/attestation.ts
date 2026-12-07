// Device attestation for the mobile app (WebCrypto over node:crypto).
import { webcrypto } from "node:crypto";

const subtle = webcrypto.subtle;
const encoder = new TextEncoder();

export async function issueDeviceSignature(deviceId: string): Promise<ArrayBuffer> {
  const keyPair = await subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await subtle.sign("RSASSA-PKCS1-v1_5", keyPair.privateKey, encoder.encode(deviceId));
  return signature;
}

export async function issueDeviceSignatureP256(deviceId: string): Promise<ArrayBuffer> {
  const keyPair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
  return subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, encoder.encode(deviceId));
}

export async function verifyReceipt(receipt: ArrayBuffer, publicKey: CryptoKey): Promise<boolean> {
  return subtle.verify({ name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" }, publicKey, receipt, encoder.encode("receipt"));
}

export async function rotateMasterKey(): Promise<CryptoKeyPair> {
  return subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
}

export async function digestPayload(payload: string): Promise<ArrayBuffer> {
  return subtle.digest("SHA-256", encoder.encode(payload));
}
