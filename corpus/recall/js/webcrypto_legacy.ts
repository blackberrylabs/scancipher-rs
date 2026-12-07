const iv = CryptoJS.enc.Hex.parse("00112233445566778899aabbccddeeff");
const ivBuffer = Buffer.from("0123456789abcdef", "utf8");

async function legacyWrap(key: CryptoKey, message: string): Promise<ArrayBuffer> {
  const encoder = new TextEncoder();
  return crypto.subtle.encrypt({ name: "RSA-OAEP" }, key, encoder.encode(message));
}

async function legacyAgreement(privateKey: CryptoKey, peer: CryptoKey): Promise<ArrayBuffer> {
  return crypto.subtle.deriveBits({ name: "ECDH", namedCurve: "P-256" }, privateKey, peer, 256);
}

async function legacySign(key: CryptoKey, data: ArrayBuffer): Promise<ArrayBuffer> {
  return crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5", hash: "SHA-1" }, key, data);
}

async function modernSeal(key: CryptoKey, message: string): Promise<ArrayBuffer> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, new TextEncoder().encode(message));
}

async function legacyDigest(data: ArrayBuffer): Promise<ArrayBuffer> {
  return crypto.subtle.digest("SHA-256", data);
}
