import java.util.Arrays;
import java.util.IdentityHashMap;

public final class SecretMemory {
    private static final IdentityHashMap<char[], Boolean> PASSWORDS = new IdentityHashMap<>();
    private static boolean closed;

    private SecretMemory() { }

    public static synchronized char[] track(char[] password) {
        if (password == null) return null;
        boolean accepted = false;
        try {
            if (closed) throw new IllegalStateException("Password entry cancelled.");
            PASSWORDS.put(password, Boolean.TRUE);
            accepted = true;
            return password;
        } finally {
            if (!accepted) Arrays.fill(password, '\0');
        }
    }

    public static synchronized void clear(char[] password) {
        if (password != null) {
            Arrays.fill(password, '\0');
            PASSWORDS.remove(password);
        }
    }

    public static synchronized void clearAll() {
        closed = true;
        for (char[] password : PASSWORDS.keySet()) Arrays.fill(password, '\0');
        PASSWORDS.clear();
    }
}