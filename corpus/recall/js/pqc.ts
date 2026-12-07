import { MlKem768 } from "mlkem";

async function encapsulate(recipientPublicKey: Uint8Array) {
  const kem = new MlKem768();
  const { cipherText, sharedSecret } = await kem.encapsulate(recipientPublicKey);
  return { cipherText, sharedSecret };
}

async function makeKyberKeyPair() {
  const kem = new MlKem768();
  const { publicKey, secretKey } = await kem.generateKeypair();
  return { publicKey, secretKey };
}

export { encapsulate, makeKyberKeyPair };
