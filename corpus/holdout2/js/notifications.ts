// APNs push payload sealing for the companion mobile backend.
import { webcrypto as crypto } from 'node:crypto';

interface PushEnvelope {
  token: string;
  payload: ArrayBuffer;
}

const WRAP_NONCE = new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { ml_kem768 } = require('@noble/post-quantum');

async function sealEnvelope(envelope: PushEnvelope, key: CryptoKey): Promise<ArrayBuffer> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, envelope.payload);
}

async function sessionSignature(privateKey: CryptoKey, data: ArrayBuffer): Promise<ArrayBuffer> {
  return crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, privateKey, data);
}

async function peerSharedSecret(publicKey: CryptoKey): Promise<CryptoKey> {
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'ECDH', public: publicKey },
    pair.privateKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
}

function oneTimeCode(): string {
  return Math.floor(Math.random() * 900000 + 100000).toFixed(0);
}

function deviceSharedSecret(): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const pair = ml_kem768.keypairgen();
  return { publicKey: pair.publicKey, secretKey: pair.secretKey };
}

function receiptDigest(receipt: ArrayBuffer): Promise<ArrayBuffer> {
  return crypto.subtle.digest('SHA-256', receipt);
}

async function passwordKey(password: string, salt: Uint8Array): Promise<ArrayBuffer> {
  const material = await crypto.subtle.importKey('raw', Buffer.from(password), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, material, 256);
}

export { sealEnvelope, sessionSignature, peerSharedSecret, oneTimeCode, deviceSharedSecret, receiptDigest };
