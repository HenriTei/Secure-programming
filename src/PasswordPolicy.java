import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

public final class PasswordPolicy {
    private PasswordPolicy() { }

    public static boolean validNewLength(char[] password) {
        if (password == null || password.length > 128) return false;
        int count = 0;
        for (int i = 0; i < password.length; i++) {
            if (Character.isHighSurrogate(password[i])) {
                if (++i >= password.length || !Character.isLowSurrogate(password[i])) return false;
            } else if (Character.isLowSurrogate(password[i])) return false;
            count++;
        }
        return count >= 15;
    }

    public static void validateNew(String username, char[] password) {
        if (!validNewLength(password)) throw new IllegalArgumentException("Invalid new password length.");
        if (username != null && username.length() == password.length) {
            boolean same = true;
            for (int i = 0; i < password.length; i++) {
                if (Character.toLowerCase(password[i]) != username.charAt(i)) same = false;
            }
            if (same) throw new IllegalArgumentException("Choose a different password.");
        }
        ByteBuffer encoded = null;
        byte[] digest = null;
        try {
            encoded = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(password));
            MessageDigest hash = MessageDigest.getInstance("SHA-256");
            hash.update(encoded);
            digest = hash.digest();
            if (PasswordBlocklist.contains(digest)) {
                throw new IllegalArgumentException("Choose a different password.");
            }
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("Invalid password encoding.");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Password checking is unavailable.");
        } finally {
            if (digest != null) Arrays.fill(digest, (byte) 0);
            if (encoded != null && encoded.hasArray()) Arrays.fill(encoded.array(), (byte) 0);
        }
    }
}