import java.security.MessageDigest;
import java.util.Random;

public class CryptoService {
    byte[] digest(byte[] input) throws Exception {
        return MessageDigest.getInstance("MD5").digest(input);
    }

    int token() {
        return new Random().nextInt();
    }
}
