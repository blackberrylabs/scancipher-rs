package com.example.licensing;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Date;
import java.util.concurrent.ThreadLocalRandom;
import javax.crypto.KeyAgreement;
import org.apache.commons.codec.digest.DigestUtils;
import org.bouncycastle.crypto.engines.RC4Engine;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.pqc.jcajce.spec.DilithiumParameterSpec;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;

/** Issues and checks software licences for on-premise customers. */
public class LicenseAuthority {

    enum Tier {
        TRIAL(1024, "SHA1withRSA"),
        STANDARD(2048, "SHA256withRSA"),
        ENTERPRISE(4096, "SHA384withRSA");

        final int bits;
        final String scheme;

        Tier(int bits, String scheme) {
            this.bits = bits;
            this.scheme = scheme;
        }
    }

    private static final String ADMIN_PASSWORD = "Lic3nse-Adm1n!";
    private static final String LEGACY_SCHEME = "MD5withRSA";
    private static final String BANNER = "Licences are signed with RSA-4096 for enterprise customers";
    private static final String SIGNING_PEM = "-----BEGIN PRIVATE KEY-----\n"
            + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n"
            + "MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu\n"
            + "-----END PRIVATE KEY-----\n";

    private KeyPair generate(String algorithm, int size) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm);
        generator.initialize(size);
        return generator.generateKeyPair();
    }

    public KeyPair trialKeys() throws Exception {
        return generate("RSA", Tier.TRIAL.bits);
    }

    public KeyPair enterpriseKeys() throws Exception {
        return generate("RSA", Tier.ENTERPRISE.bits);
    }

    public KeyPair resellerKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA");
        int strength = 512;
        kpg.initialize(strength, new SecureRandom());
        return kpg.generateKeyPair();
    }

    public KeyPair offlineKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp192r1"));
        return kpg.generateKeyPair();
    }

    public KeyPair onlineKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }

    public byte[] sign(Tier tier, PrivateKey key, byte[] licence) throws Exception {
        Signature signature = Signature.getInstance(tier.scheme);
        signature.initSign(key);
        signature.update(licence);
        return signature.sign();
    }

    public byte[] signTrial(PrivateKey key, byte[] licence) throws Exception {
        Signature signature = Signature.getInstance(Tier.TRIAL.scheme);
        signature.initSign(key);
        signature.update(licence);
        return signature.sign();
    }

    public byte[] signArchive(PrivateKey key, byte[] licence) throws Exception {
        Signature signature = Signature.getInstance(LEGACY_SCHEME);
        signature.initSign(key);
        signature.update(licence);
        return signature.sign();
    }

    public byte[] signModern(PrivateKey key, byte[] licence) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(key);
        signature.update(licence);
        return signature.sign();
    }

    public KeyAgreement activationAgreement() throws Exception {
        return KeyAgreement.getInstance("X25519");
    }

    public KeyPair postQuantumSigner() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Dilithium", "BCPQC");
        kpg.initialize(DilithiumParameterSpec.dilithium3, new SecureRandom());
        return kpg.generateKeyPair();
    }

    public KeyPair postQuantumTransport() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-KEM", "BC");
        kpg.initialize(MLKEMParameterSpec.ml_kem_768, new SecureRandom());
        return kpg.generateKeyPair();
    }

    public String portalToken(String customer, PrivateKey key) {
        return Jwts.builder()
                .setSubject(customer)
                .setExpiration(Date.from(Instant.now().plusSeconds(3600)))
                .signWith(key, SignatureAlgorithm.PS256)
                .compact();
    }

    public String serviceToken(String service) {
        byte[] secret = "c2VydmljZS10by1zZXJ2aWNlLXNpZ25pbmcta2V5LTAx".getBytes();
        return Jwts.builder().setSubject(service)
                .signWith(SignatureAlgorithm.HS256, secret)
                .compact();
    }

    public String machineId(String hardwareProfile) {
        return DigestUtils.md5Hex(hardwareProfile);
    }

    public String machineIdV2(String hardwareProfile) {
        return DigestUtils.sha256Hex(hardwareProfile);
    }

    public String legacyChecksum(byte[] licence) {
        return DigestUtils.sha1Hex(licence);
    }

    public RC4Engine obfuscator(byte[] key) {
        RC4Engine engine = new RC4Engine();
        engine.init(true, new KeyParameter(key));
        return engine;
    }

    public String activationCode() {
        long value = ThreadLocalRandom.current().nextLong(100_000_000L, 999_999_999L);
        return Long.toString(value);
    }

    public int pollJitterMillis() {
        return ThreadLocalRandom.current().nextInt(250);
    }

    public boolean checkAdmin(String supplied) {
        return ADMIN_PASSWORD.equals(supplied);
    }
}
