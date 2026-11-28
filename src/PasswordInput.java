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

        char[] password = console.readPassword("Password: ");

        if (password == null) {
            throw new IllegalArgumentException("Password entry cancelled.");
        }

        boolean accepted = false;
        char[] confirmation = null;

        try {
            if (password.length < 15 || password.length > 128) {
                throw new IllegalArgumentException(
                    "Use a password between 15 and 128 characters."
                );
            }

            confirmation = console.readPassword("Confirm password: ");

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
                Arrays.fill(confirmation, '\0');
            }

            if (!accepted) {
                Arrays.fill(password, '\0');
            }
        }
    }
}
