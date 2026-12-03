import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public final class CryptoSupport {
    public static final int KEY_BYTES = 32;
    public static final int SALT_BYTES = 16;
    public static final int MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024;

    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int TAG_BYTES = TAG_BITS / 8;
    private static final int ITERATIONS = 600_000;

    private static final SecureRandom RANDOM = new SecureRandom();

    
    private static final byte[] KEY_PURPOSE =
        "SFM-file-key-v1:".getBytes(StandardCharsets.US_ASCII);

    private CryptoSupport() {
    }

    public static byte[] createFileKey() {
        return randomBytes(KEY_BYTES);
    }

    public static byte[] createSalt() {
        return randomBytes(SALT_BYTES);
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    public static byte[] deriveWrappingKey(char[] password, byte[] salt)
            throws GeneralSecurityException {

        if (password == null
                || password.length < 10
                || password.length > 128) {
            throw new IllegalArgumentException("Invalid password length.");
        }

        if (salt == null || salt.length != SALT_BYTES) {
            throw new IllegalArgumentException("Invalid encryption salt.");
        }

        byte[] purposeSalt = ByteBuffer
            .allocate(KEY_PURPOSE.length + SALT_BYTES)
            .put(KEY_PURPOSE)
            .put(salt)
            .array();

        PBEKeySpec specification = new PBEKeySpec(
            password,
            purposeSalt,
            ITERATIONS,
            KEY_BYTES * 8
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

    public static byte[] encrypt(
            byte[] plaintext,
            byte[] key,
            byte[] context) throws GeneralSecurityException {

        validateKeyAndContext(key, context);

        if (plaintext == null
                || plaintext.length > MAX_PLAINTEXT_BYTES) {
            throw new IllegalArgumentException(
                "Plaintext exceeds the supported size or is missing."
            );
        }

        byte[] nonce = randomBytes(NONCE_BYTES);

        SecretKeySpec secretKey = new SecretKeySpec(key, "AES");
        byte[] output = null;
        boolean complete = false;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(context);
            output = new byte[NONCE_BYTES + cipher.getOutputSize(plaintext.length)];
            System.arraycopy(nonce, 0, output, 0, NONCE_BYTES);
            int written = cipher.doFinal(plaintext, 0, plaintext.length, output, NONCE_BYTES);
            if (written != output.length - NONCE_BYTES) {
                throw new GeneralSecurityException("Unexpected encrypted size.");
            }
            complete = true;
            return output;
        } finally {
            if (!complete && output != null) Arrays.fill(output, (byte) 0);
            try { secretKey.destroy(); }
            catch (javax.security.auth.DestroyFailedException e) { }
        }
    }

    public static byte[] decrypt(
            byte[] encrypted,
            byte[] key,
            byte[] context) throws GeneralSecurityException {

        validateKeyAndContext(key, context);

        if (encrypted == null
                || encrypted.length < NONCE_BYTES + TAG_BYTES
                || encrypted.length >
                    MAX_PLAINTEXT_BYTES + NONCE_BYTES + TAG_BYTES) {
            throw new IllegalArgumentException(
                "Invalid encrypted data size."
            );
        }

        byte[] nonce = Arrays.copyOfRange(encrypted, 0, NONCE_BYTES);

        SecretKeySpec secretKey = new SecretKeySpec(key, "AES");
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(context);
            return cipher.doFinal(encrypted, NONCE_BYTES, encrypted.length - NONCE_BYTES);
        } finally {
            try { secretKey.destroy(); }
            catch (javax.security.auth.DestroyFailedException e) { }
        }
    }

    private static void validateKeyAndContext(
            byte[] key, byte[] context) {

        if (key == null || key.length != KEY_BYTES) {
            throw new IllegalArgumentException("Invalid encryption key.");
        }

        if (context == null
                || context.length == 0
                || context.length > 1024) {
            throw new IllegalArgumentException(
                "Invalid encryption context."
            );
        }
    }
}