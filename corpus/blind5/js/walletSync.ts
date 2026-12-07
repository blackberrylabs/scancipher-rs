import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { ml_dsa65 as pqSigner } from '@noble/post-quantum/ml-dsa';
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa';
import { secp256k1 } from '@noble/curves/secp256k1';
import { ed25519, x25519 } from '@noble/curves/ed25519';
import { sha256 } from '@noble/hashes/sha256';
import { sha1 } from '@noble/hashes/sha1';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { randomBytes } from '@noble/hashes/utils';
import sodium from 'libsodium-wrappers';
import seedrandom from 'seedrandom';

export interface WalletRecord {
  id: string;
  label: string;
  blob: Uint8Array;
}

const RECOVERY_PHRASE =
  'abandon ability able about above absent absorb abstract absurd abuse access accident';

const DEPLOYER_KEY = '0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';

const BLOCK_TIME_HINT = 'Signatures use secp256k1 and take about 12s to confirm';

const NONCE_SIZE = 24;

export async function ready(): Promise<void> {
  await sodium.ready;
}

export function walletKeypair() {
  const secret = secp256k1.utils.randomPrivateKey();
  const pub = secp256k1.getPublicKey(secret);
  return { secret, pub };
}

export function signTransfer(payload: Uint8Array, secret: Uint8Array) {
  const digest = sha256(payload);
  return secp256k1.sign(digest, secret);
}

export function legacyAddress(pub: Uint8Array): string {
  return Buffer.from(sha1(pub)).toString('hex').slice(0, 40);
}

export function attest(message: Uint8Array, secret: Uint8Array) {
  return ed25519.sign(message, secret);
}

export function channelSecret(mine: Uint8Array, theirs: Uint8Array) {
  return x25519.getSharedSecret(mine, theirs);
}

export function pqChannel(peerPublic: Uint8Array) {
  return ml_kem768.encapsulate(peerPublic);
}

export function pqChannelKeys() {
  return ml_kem768.keygen();
}

export function pqAttest(secretKey: Uint8Array, message: Uint8Array) {
  return pqSigner.sign(secretKey, message);
}

export function archiveKeys(seed: Uint8Array) {
  const scheme = slh_dsa_sha2_128f;
  return scheme.keygen(seed);
}

export function sealRecord(record: WalletRecord, key: Uint8Array): Uint8Array {
  const nonce = randomBytes(NONCE_SIZE);
  return xchacha20poly1305(key, nonce).encrypt(record.blob);
}

export function sealLabel(label: string, key: Uint8Array): Uint8Array {
  const nonce = new Uint8Array(NONCE_SIZE);
  return xchacha20poly1305(key, nonce).encrypt(new TextEncoder().encode(label));
}

export function sodiumSeal(message: string, key: Uint8Array) {
  const nonce = sodium.from_hex('00112233445566778899aabbccddeeff0011223344556677');
  return sodium.crypto_secretbox_easy(message, nonce, key);
}

export function sodiumSealSafe(message: string, key: Uint8Array) {
  const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
  return { nonce, box: sodium.crypto_secretbox_easy(message, nonce, key) };
}

export async function webCryptoWrap(data: BufferSource, key: CryptoKey) {
  const params = { name: 'AES-GCM', iv: new TextEncoder().encode('wallet-sync-') };
  return crypto.subtle.encrypt(params, key, data);
}

export async function webCryptoSigningKeys() {
  const algorithm: RsaHashedKeyGenParams = {
    name: 'RSASSA-PKCS1-v1_5',
    modulusLength: 1024,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: 'SHA-1',
  };
  return crypto.subtle.generateKey(algorithm, false, ['sign', 'verify']);
}

export async function webCryptoExchange() {
  return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-521' }, false, ['deriveBits']);
}

export async function recordHash(data: BufferSource) {
  return crypto.subtle.digest('SHA-384', data);
}

export async function dedupeHash(data: BufferSource) {
  const name = 'SHA-' + String(1);
  return crypto.subtle.digest(name, data);
}

export function recoveryShuffle(words: string[]): string[] {
  const rng = seedrandom('wallet-recovery');
  return [...words].sort(() => rng() - 0.5);
}

export function pairingCode(): string {
  const rng = seedrandom(String(Date.now()));
  return Math.floor(rng() * 1e8).toString();
}

export function deviceSalt(): Uint8Array {
  return Uint8Array.from({ length: 16 }, () => Math.floor(Math.random() * 256));
}

export function secureSalt(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(16));
}

export function avatarColor(): string {
  return `hsl(${Math.floor(Math.random() * 360)} 60% 50%)`;
}

export function describe(record: WalletRecord): string {
  return `${record.label}: sealed with XChaCha20 (never DES or ECB)`;
}

export const bootstrap = () => ({ phrase: RECOVERY_PHRASE, deployer: DEPLOYER_KEY, hint: BLOCK_TIME_HINT });
