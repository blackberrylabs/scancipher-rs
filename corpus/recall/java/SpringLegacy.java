import java.security.MessageDigest;

public class SpringLegacy {

    // Provisioning material, still pinned in code for the 2018 fleet.
    private static final byte[] bootKey = new byte[] {
        0x1f, 0x2e, 0x3d, 0x4c, 0x5b, 0x6a, 0x79, 0x08,
        (byte) 0x9a, (byte) 0xab, (byte) 0xbc, (byte) 0xcd
    };
    private static final byte[] sessionIv = new byte[] {
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, (byte) 0x87
    };

    public String legacyHash(String credential) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return digest.digest(credential.getBytes()).toString();
    }

    public org.springframework.security.crypto.password.PasswordEncoder legacyEncoder() {
        return new org.springframework.security.crypto.password.Md5PasswordEncoder();
    }

    public org.springframework.security.crypto.password.PasswordEncoder legacyLdapEncoder() {
        return new org.springframework.security.crypto.password.LdapShaPasswordEncoder();
    }

    public org.springframework.security.crypto.password.PasswordEncoder legacyDigestEncoder() {
        return new org.springframework.security.crypto.password.MessageDigestPasswordEncoder("MD5");
    }

    public org.springframework.security.crypto.password.PasswordEncoder legacyShaEncoder() {
        return new org.springframework.security.crypto.password.MessageDigestPasswordEncoder("SHA-1");
    }

    public org.springframework.security.crypto.password.PasswordEncoder legacyShaEncoderClass() {
        return new org.springframework.security.crypto.password.ShaPasswordEncoder();
    }

    public org.springframework.security.crypto.password.PasswordEncoder modernEncoder() {
        return new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12);
    }

    public int[] keyCodeValues() {
        int[] keyCodeValues = { 1, 2, 3, 4 };
        return keyCodeValues;
    }
}
