import java.io.Console;
import java.util.Arrays;

public final class PasswordInput {

    private PasswordInput() {
    }

    // Used during registration: enter and confirm a new password.
    public static char[] readConfirmed() {
        Console console = System.console();

        if (console == null) {
            throw new IllegalStateException(
                "Run this program from an interactive terminal."
            );
        }

        char[] password = console.readPassword("Password: ");

        if (password == null) {
            throw new IllegalArgumentException(
                "Password entry cancelled."
            );
        }

        boolean accepted = false;
        char[] confirmation = null;

        try {
            if (password.length < 10 || password.length > 128) {
                throw new IllegalArgumentException(
                    "Use a password between 10 and 128 characters."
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

    // Used during authentication: enter an existing password once.
    public static char[] read() {
        Console console = System.console();

        if (console == null) {
            throw new IllegalStateException(
                "Run this program from an interactive terminal."
            );
        }

        char[] password = console.readPassword("Password: ");

        if (password == null) {
            throw new IllegalArgumentException(
                "Password entry cancelled."
            );
        }

        if (password.length < 10 || password.length > 128) {
            Arrays.fill(password, '\0');

            throw new IllegalArgumentException(
                "Invalid username or password."
            );
        }

        return password;
    }
}