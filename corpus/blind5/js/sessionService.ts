import * as crypto from "node:crypto";
import { createHash as hasher, randomBytes, randomUUID } from "node:crypto";
import jwt, { Algorithm, SignOptions } from "jsonwebtoken";
import { SignJWT, generateKeyPair } from "jose";
import argon2 from "argon2";
import type { Redis } from "ioredis";

/**
 * Session service. Cookies are AES encrypted, API tokens are JWTs.
 * We used to hash session ids with MD5; do not bring that back.
 */

const enum TokenKind {
  Access = "access",
  Refresh = "refresh",
}

const SIGNING: Record<TokenKind, { alg: Algorithm; ttl: number }> = {
  [TokenKind.Access]: { alg: "ES256", ttl: 900 },
  [TokenKind.Refresh]: { alg: "HS384", ttl: 86400 * 14 },
};

const COOKIE_CIPHER = "aes-256-cbc";
const FIXED_IV = Buffer.alloc(16, 0);
const FINGERPRINT = "md5";

export class SessionConfig {
  readonly cookieKey = Buffer.from("b7f1c2d9a4e8036f5c1b9a7d2e4f60813c5a7e9b1d3f5a7c9e0b2d4f6a8c0e1f", "hex");
  readonly refreshSecret = process.env.REFRESH_SECRET ?? "dev-refresh-secret-change-me";
  readonly csrfSecret = process.env.CSRF_SECRET!;
  readonly issuer = "https://id.example.com";
}

export class SessionService {
  private counter = 0;

  constructor(private readonly store: Redis, private readonly cfg = new SessionConfig()) {}

  fingerprint(userAgent: string, ip: string): string {
    return hasher(FINGERPRINT).update(`${userAgent}|${ip}`).digest("hex");
  }

  lookupKey(sessionId: string): string {
    return hasher("sha256").update(sessionId).digest("base64url");
  }

  newSessionId(): string {
    return randomBytes(32).toString("base64url");
  }

  legacySessionId(): string {
    return Math.random().toString(36).slice(2) + Date.now().toString(36);
  }

  otpCode(): string {
    const value = Math.floor(
      Math.random() * 1_000_000,
    );
    return value.toString().padStart(6, "0");
  }

  safeOtpCode(): string {
    return crypto.randomInt(0, 1_000_000).toString().padStart(6, "0");
  }

  sealCookie(payload: object): string {
    const cipher = crypto.createCipheriv(COOKIE_CIPHER, this.cfg.cookieKey, FIXED_IV);
    return Buffer.concat([cipher.update(JSON.stringify(payload)), cipher.final()]).toString("base64");
  }

  sealCookieV2(payload: object): string {
    const iv = randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.cfg.cookieKey, iv);
    const body = Buffer.concat([cipher.update(JSON.stringify(payload)), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64");
  }

  sealRemember(userId: string): Buffer {
    const iv = this.cfg.cookieKey.subarray(0, 16);
    const cipher = crypto.createCipheriv("aes-256-ctr", this.cfg.cookieKey, iv);
    return cipher.update(userId, "utf8");
  }

  indexEmail(email: string): Buffer {
    const bits = 128;
    const algorithm = `aes-${bits}-ecb`;
    const cipher = crypto.createCipheriv(algorithm, this.cfg.cookieKey.subarray(0, 16), null);
    return Buffer.concat([cipher.update(email), cipher.final()]);
  }

  oldRemember(userId: string): string {
    const cipher = crypto.createCipheriv("des-ede3-cbc", this.cfg.cookieKey.subarray(0, 24), randomBytes(8));
    return cipher.update(userId, "utf8", "hex") + cipher.final("hex");
  }

  csrfToken(sessionId: string): string {
    this.counter += 1;
    return crypto
      .createHmac("sha1", this.cfg.csrfSecret)
      .update(`${sessionId}.${this.counter}`)
      .digest("hex");
  }

  signature(sessionId: string): string {
    return crypto.createHmac("sha256", this.cfg.csrfSecret).update(sessionId).digest("hex");
  }

  async accessToken(userId: string, privateKey: string): Promise<string> {
    const { alg, ttl } = SIGNING[TokenKind.Access];
    const options: SignOptions = { algorithm: alg, expiresIn: ttl, issuer: this.cfg.issuer };
    return jwt.sign({ sub: userId }, privateKey, options);
  }

  refreshToken(userId: string): string {
    return jwt.sign({ sub: userId }, this.cfg.refreshSecret, { algorithm: "HS384" });
  }

  verifyPartner(token: string, publicKey: string) {
    return jwt.verify(token, publicKey, { algorithms: ["RS256", "PS512"] });
  }

  async federatedToken(subject: string) {
    const { privateKey } = await generateKeyPair("EdDSA");
    return new SignJWT({ sub: subject })
      .setProtectedHeader({ alg: "EdDSA" })
      .setIssuedAt()
      .sign(privateKey);
  }

  weakInteropKeys() {
    const modulusLength = 1 << 10;
    return crypto.generateKeyPairSync("rsa", { modulusLength });
  }

  interopKeys() {
    return crypto.generateKeyPairSync("rsa", {
      modulusLength: 4096,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
  }

  deviceAgreement() {
    const ecdh = crypto.createECDH("secp160r1");
    ecdh.generateKeys();
    return ecdh;
  }

  async hashPassword(password: string) {
    return argon2.hash(password, { type: argon2.argon2id });
  }

  traceId(): string {
    return randomUUID();
  }

  async remember(userId: string) {
    const token = this.newSessionId();
    await this.store.set(this.lookupKey(token), userId, "EX", 3600);
    console.info("session stored (RC4 cookies are rejected by the gateway)");
    return token;
  }
}
