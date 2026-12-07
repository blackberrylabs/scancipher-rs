package com.acme.documents.sign;

import java.io.OutputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.util.Random;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.engines.BlowfishEngine;
import org.bouncycastle.crypto.engines.RC4Engine;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.paddings.PKCS7Padding;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

/**
 * Signs and seals generated PDF documents before they are emailed to
 * customers. The SHA-1 digest is only used for the archive index that
 * the court-discovery tooling still consumes.
 */
public final class PdfSigner {

    private static final byte[] PDF_IV_BYTES = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        (byte) 0x88, (byte) 0x99, (byte) 0xaa, (byte) 0xbb,
        (byte) 0xcc, (byte) 0xdd, (byte) 0xee, (byte) 0xff
    };

    private static final byte[] SIGNER_KEY_BYTES = {
        0x4e, 0x6f, 0x74, 0x41, 0x52, 0x65, 0x61, 0x6c,
        0x4b, 0x65, 0x79, 0x21, 0x21, 0x21, 0x24, 0x24
    };

    private static final String SIGNING_PASSWORD = "pdf-signer-vault-passphrase";

    private final SecureRandom random = new SecureRandom();

    public byte[] archiveIndexDigest(byte[] pdf) {
        SHA1Digest digest = new SHA1Digest();
        digest.update(pdf, 0, pdf.length);
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);
        return out;
    }

    public byte[] integrityDigest(byte[] pdf) {
        SHA3Digest digest = new SHA3Digest(256);
        digest.update(pdf, 0, pdf.length);
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);
        return out;
    }

    public byte[] legacySeal(byte[] plaintext) throws Exception {
        PaddedBufferedBlockCipher cipher = new PaddedBufferedBlockCipher(
                new CBCBlockCipher(new BlowfishEngine()), new PKCS7Padding());
        cipher.init(true, new ParametersWithIV(
                new KeyParameter(SIGNER_KEY_BYTES), PDF_IV_BYTES));
        byte[] buffer = new byte[cipher.getOutputSize(plaintext.length)];
        int len = cipher.processBytes(plaintext, 0, plaintext.length, buffer, 0);
        len += cipher.doFinal(buffer, len);
        byte[] out = new byte[len];
        System.arraycopy(buffer, 0, out, 0, len);
        return out;
    }

    public byte[] legacyRC4Seal(byte[] plaintext) {
        RC4Engine engine = new RC4Engine();
        engine.init(true, new KeyParameter(SIGNER_KEY_BYTES));
        byte[] out = new byte[plaintext.length];
        engine.processBytes(plaintext, 0, plaintext.length, out, 0);
        return out;
    }

    public byte[] ecbSeal(byte[] plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(SIGNER_KEY_BYTES, "AES"));
        return cipher.doFinal(plaintext);
    }

    public byte[] gcmSeal(byte[] plaintext, SecretKeySpec key) throws Exception {
        byte[] iv = new byte[12];
        random.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
        byte[] sealed = cipher.doFinal(plaintext);
        byte[] out = new byte[12 + sealed.length];
        System.arraycopy(iv, 0, out, 0, 12);
        System.arraycopy(sealed, 0, out, 12, sealed.length);
        return out;
    }

    public KeyPair provisionSigningKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        return generator.generateKeyPair();
    }

    public KeyPair provisionQuantumSafeKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA-44", "BC");
        return generator.generateKeyPair();
    }

    public KeyPair provisionIdentityKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519", "BC");
        return generator.generateKeyPair();
    }

    public String stampFilename(String customerRef) {
        Random legacyRandom = new Random();
        return String.format("%s-%d.pdf", customerRef, legacyRandom.nextLong());
    }

    public byte[] ecdhWrap(PrivateKey key) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        KeyPair ephemeral = generator.generateKeyPair();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        return cipher.doFinal(key.getEncoded());
    }

    public void writeSignatureBlock(OutputStream out, byte[] signature) throws Exception {
        out.write("-----BEGIN SIGNATURE-----\n".getBytes());
        out.write(signature);
        out.write("\n-----END SIGNATURE-----\n".getBytes());
    }

    public String vaultStatus() {
        return "vault ok; unlocked with " + (SIGNING_PASSWORD.isEmpty() ? "env" : "file") + " credentials";
    }
}
