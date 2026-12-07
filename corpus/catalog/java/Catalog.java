// Systematic crypto API matrix: JCA, JJWT and Commons.
import java.security.*;
import java.util.Random;
import javax.crypto.*;

public byte[] legacyChecksum(byte[] data) throws Exception {
    return MessageDigest.getInstance("MD5").digest(data);
}
public byte[] legacyFingerprint(byte[] data) throws Exception {
    return MessageDigest.getInstance("SHA-1").digest(data);
}
public byte[] legacyDigest(byte[] data) throws Exception {
    return MessageDigest.getInstance("SHA1").digest(data);
}
public byte[] legacyMac(Key key) throws Exception {
    Mac mac = Mac.getInstance("HmacSHA1");
    mac.init(key);
    return mac.doFinal();
}
public byte[] legacyMac2(Key key) throws Exception {
    Mac mac = Mac.getInstance("HmacMD5");
    mac.init(key);
    return mac.doFinal();
}
public SecretKey legacyMacKey() throws Exception {
    return KeyGenerator.getInstance("HmacSHA1").generateKey();
}
public SecretKey macKey(byte[] raw) {
    return new SecretKeySpec(raw, "HmacSHA1");
}
public byte[] legacyBlock(Key key, byte[] data) throws Exception {
    return Cipher.getInstance("DES/CBC/PKCS5Padding").doFinal(data);
}
public byte[] legacyStream(Key key, byte[] data) throws Exception {
    return Cipher.getInstance("RC4").doFinal(data);
}
public byte[] checksum(byte[] data) throws Exception {
    return MessageDigest.getInstance("SHA-256").digest(data);
}
public byte[] mac(Key key) throws Exception {
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(key);
    return mac.doFinal();
}
public byte[] exportBundle(Key key, byte[] data) throws Exception {
    return Cipher.getInstance("DESede/CBC/PKCS5Padding").doFinal(data);
}
public byte[] seal(Key key, byte[] data) throws Exception {
    return Cipher.getInstance("AES/GCM/NoPadding").doFinal(data);
}
public KeyPair legacyKeyPair() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(1024);
    return kpg.generateKeyPair();
}
public KeyPair legacyDeviceKey() throws Exception {
    KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
    ecGen.initialize(192);
    return ecGen.generateKeyPair();
}
public SecretKey freshKey() throws Exception {
    return KeyGenerator.getInstance("AES").generateKey();
}
public byte[] legacyHeader(Key key, byte[] data) throws Exception {
    return Cipher.getInstance("AES/ECB/PKCS5Padding").doFinal(data);
}
public byte[] bareAes(Key key, byte[] data) throws Exception {
    return Cipher.getInstance("AES").doFinal(data);
}
    private static final byte[] FIXED_IV = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    private static byte[] ArchiveIV =
            { 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11 };
public int legacyOtp() {
    return new Random().nextInt(1000000);
}
public int fixtureValue() {
    Random rng = new Random(1337);
    return rng.nextInt(1000);
}
public byte[] freshSalt() {
    byte[] salt = new byte[16];
    new SecureRandom().nextBytes(salt);
    return salt;
}
public KeyPair rotateKeys() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(2048);
    return kpg.generateKeyPair();
}
public byte[] legacySign(Key key, byte[] data) throws Exception {
    return Signature.getInstance("SHA256withRSA").sign();
}
public KeyAgreement ephemeral() throws Exception {
    return KeyAgreement.getInstance("X25519");
}
public KeyPair edKeyPair() throws Exception {
    return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
}
public String signToken(Key key, String claims) {
    return Jwts.builder().claim("iss", "acme").signWith(key, SignatureAlgorithm.ES256).compact();
}
public String signDeviceToken(ECPrivateKey key) {
    return builder.sign(com.auth0.jwt.algorithms.Algorithm.ECDSA256(null, key));
}
public KeyPair pqcKeys() throws Exception {
    return KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
}
    private static final String LEGACY_PQC_SIG = "Dilithium2";
    private static final String KEM_ALGORITHM = "Kyber768";
    logger.info("ml-kem rollout tracked in SEC-118")
    // TODO: replace the sha1 certificate pin with sha256
