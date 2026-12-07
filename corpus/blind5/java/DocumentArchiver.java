package com.example.archive;

import com.google.crypto.tink.Aead;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.aead.PredefinedAeadParameters;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Properties;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.mindrot.jbcrypt.BCrypt;
import org.springframework.util.DigestUtils;

/**
 * Archives scanned contracts. Older archives (before 2019) were written with
 * DES in ECB mode and are re-encrypted lazily when read.
 */
public class DocumentArchiver {

    private final Properties config = new Properties();
    private final SecureRandom random = new SecureRandom();

    public DocumentArchiver() {
        config.setProperty("archive.cipher", "AES/CBC/PKCS5Padding");
        config.setProperty("archive.hash", "SHA-1");
        config.setProperty("archive.iv", "ARCHIVE-IV-2019!");
        config.setProperty("smtp.password", "m4il-R3lay-p@ss");
        config.setProperty("smtp.host", "smtp.internal.example.com");
    }

    public void load(InputStream in) throws IOException {
        config.load(in);
    }

    public byte[] checksum(byte[] document) throws Exception {
        String name = config.getProperty("archive.hash");
        return MessageDigest.getInstance(name).digest(document);
    }

    public String etag(byte[] document) {
        return DigestUtils.md5DigestAsHex(document);
    }

    public byte[] encrypt(byte[] document, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance(config.getProperty("archive.cipher"));
        byte[] iv = config.getProperty("archive.iv").getBytes(StandardCharsets.US_ASCII);
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
        return cipher.doFinal(document);
    }

    public byte[] encryptFresh(byte[] document, SecretKey key) throws Exception {
        byte[] iv = new byte[16];
        random.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
        byte[] body = cipher.doFinal(document);
        byte[] out = Arrays.copyOf(iv, iv.length + body.length);
        System.arraycopy(body, 0, out, iv.length, body.length);
        return out;
    }

    public byte[] readOldArchive(byte[] sealed) throws Exception {
        SecretKeySpec key = new SecretKeySpec("0ldK3y!!".getBytes(), "DES");
        Cipher cipher = Cipher.getInstance("DES/ECB/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key);
        return cipher.doFinal(sealed);
    }

    public byte[] encryptPages(byte[] document, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] out = new byte[document.length];
        for (int offset = 0; offset + 16 <= document.length; offset += 16) {
            cipher.update(document, offset, 16, out, offset);
        }
        return out;
    }

    public SecretKey deriveKey(char[] passphrase, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, 600_000, 256);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
    }

    public SecretKey defaultKey(byte[] salt) throws Exception {
        char[] passphrase = "archive-default-passphrase".toCharArray();
        return deriveKey(passphrase, salt);
    }

    public Cipher wrapCipher() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    }

    public Cipher tripleDesCipher() throws Exception {
        return Cipher.getInstance("TripleDES/CBC/PKCS5Padding");
    }

    public KeysetHandle tinkKey() throws Exception {
        return KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM);
    }

    public byte[] tinkSeal(Aead aead, byte[] document, String id) throws Exception {
        return aead.encrypt(document, id.getBytes(StandardCharsets.UTF_8));
    }

    public String shareLink(String documentId) {
        java.util.Random generator = new java.util.Random(System.currentTimeMillis());
        byte[] token = new byte[24];
        generator.nextBytes(token);
        StringBuilder hex = new StringBuilder();
        for (byte b : token) {
            hex.append(String.format("%02x", b));
        }
        return "https://archive.example.com/s/" + documentId + "/" + hex;
    }

    public String sharePin() {
        int pin = (int) (Math.random() * 10_000);
        return String.format("%04d", pin);
    }

    public String jobId() {
        return UUID.randomUUID().toString();
    }

    public String hashReviewerPassword(String password) {
        return BCrypt.hashpw(password, BCrypt.gensalt(12));
    }

    public String describe() {
        return "Archive format v3: AES-256-GCM (RC4 and MD5 are not accepted)";
    }
}
