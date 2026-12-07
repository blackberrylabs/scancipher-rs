// TypeScript flavors of the Node and WebCrypto matrix.
const crypto = require('crypto');

function legacyMac(key: Buffer, data: Buffer): Buffer {
  return crypto.createHmac('sha1', key).update(data).digest();
}
function legacyBlock(key: Buffer, data: Buffer): Buffer {
  return crypto.createCipheriv('des-cbc', key, key).final();
}
function mac(key: Buffer, data: Buffer): Buffer {
  return crypto.createHmac('sha256', key).update(data).digest();
}
function fixedNonce(key: Buffer, data: Buffer): Buffer {
  return crypto.createCipheriv('aes-256-gcm', key, Buffer.alloc(12, 0x42)).update(data);
}
function keyDerivedIv(key: Buffer, data: Buffer): Buffer {
  return crypto.createDecipheriv('des-cbc', key, key.slice(0, 8)).update(data);
}
function seal(key: Buffer, data: Buffer): Buffer {
  return crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12)).update(data);
}
function fixture(): number {
  return xorshift32(1234);
}
const signOptions = {
  alg: 'ES256',
};
function manifestSign(msg: Buffer): Buffer {
  const falcon = new Falcon(512);
  return falcon.sign(msg);
}
console.log("ml-kem handshake recorded")
// TODO: drop the sha1 digest helper from the legacy bridge
