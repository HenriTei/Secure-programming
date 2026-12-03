import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public final class PasswordHasher {
    public static final int ITERATIONS = 600_000;
    public static final int SALT_BYTES = 16;
    public static final int HASH_BYTES = 32;

    private static final SecureRandom RANDOM = new SecureRandom();

    private PasswordHasher() {
    }

    public static byte[] createSalt() {
        byte[] salt = new byte[SALT_BYTES];
        RANDOM.nextBytes(salt);
        return salt;
    }

    public static byte[] hash(char[] password, byte[] salt)
            throws GeneralSecurityException {

        if (password == null
                || password.length < 10
                || password.length > 128) {
            throw new IllegalArgumentException(
                "Use a password between 10 and 128 characters."
            );
        }

        if (salt == null || salt.length != SALT_BYTES) {
            throw new IllegalArgumentException("Invalid password salt.");
        }

        PBEKeySpec specification = new PBEKeySpec(
            password,
            salt,
            ITERATIONS,
            HASH_BYTES * 8
        );

        try {
            SecretKeyFactory factory =
                SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");

            javax.crypto.SecretKey generated = factory.generateSecret(specification);
            try {
                return generated.getEncoded();
            } finally {
                try { generated.destroy(); }
                catch (javax.security.auth.DestroyFailedException e) { }
            }
        } finally {
            specification.clearPassword();
        }
    }

    public static boolean verify(
            char[] password,
            byte[] salt,
            byte[] expectedHash) throws GeneralSecurityException {

        if (expectedHash == null || expectedHash.length != HASH_BYTES) {
            throw new IllegalArgumentException("Invalid password hash.");
        }

        byte[] candidateHash = hash(password, salt);

        try {
            return MessageDigest.isEqual(expectedHash, candidateHash);
        } finally {
            Arrays.fill(candidateHash, (byte) 0);
        }
    }
}