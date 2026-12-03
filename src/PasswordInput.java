import java.io.Console;
import java.util.Arrays;

public final class PasswordInput {

    private PasswordInput() {
    }

    
    public static char[] readConfirmed() {
        Console console = System.console();

        if (console == null) {
            throw new IllegalStateException(
                "Run this program from an interactive terminal."
            );
        }

        char[] password = SecretMemory.track(console.readPassword("Password: "));

        if (password == null) {
            throw new IllegalArgumentException(
                "Password entry cancelled."
            );
        }

        boolean accepted = false;
        char[] confirmation = null;

        try {
            if (!PasswordPolicy.validNewLength(password)) {
                throw new IllegalArgumentException(
                    "Use at least 15 characters, up to 128 UTF-16 code units."
                );
            }

            confirmation = SecretMemory.track(console.readPassword("Confirm password: "));

            if (confirmation == null) {
                throw new IllegalArgumentException(
                    "Password entry cancelled."
                );
            }

            if (!Arrays.equals(password, confirmation)) {
                throw new IllegalArgumentException(
                    "Passwords do not match."
                );
            }

            accepted = true;
            return password;

        } finally {
            if (confirmation != null) {
                SecretMemory.clear(confirmation);
            }

            if (!accepted) {
                SecretMemory.clear(password);
            }
        }
    }

    
    public static char[] read() {
        Console console = System.console();

        if (console == null) {
            throw new IllegalStateException(
                "Run this program from an interactive terminal."
            );
        }

        char[] password = SecretMemory.track(console.readPassword("Password: "));

        if (password == null) {
            throw new IllegalArgumentException(
                "Password entry cancelled."
            );
        }

        if (password.length < 10 || password.length > 128) {
            SecretMemory.clear(password);

            throw new IllegalArgumentException(
                "Invalid username or password."
            );
        }

        return password;
    }
}