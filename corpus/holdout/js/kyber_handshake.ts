// Hybrid handshake for the mesh relay client (crystals-kyber-js).
import { ml_kem768 } from "crystals-kyber-js";

export interface HandshakeResult {
  ciphertext: Uint8Array;
  sharedSecret: Uint8Array;
}

export async function clientHandshake(serverPublicKey: Uint8Array): Promise<HandshakeResult> {
  const [ciphertext, sharedSecret] = await ml_kem768.encapsulate(serverPublicKey);
  return { ciphertext, sharedSecret };
}
