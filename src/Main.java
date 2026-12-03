import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.List;
import javax.crypto.AEADBadTagException;

public final class Main {
    private static volatile byte[] emergencyReserve;
    public static void main(String[] args) {
        OperationLifecycle.install();
        int result;
        try {
            emergencyReserve = new byte[256 * 1024];
            result = run(args);
            if (!OperationLifecycle.stopping()) OperationLifecycle.finished();
        } catch (OutOfMemoryError e) {
            emergencyReserve = null;
            SecretMemory.clearAll();
            System.err.println("Error: insufficient memory. Check the operation result before retrying; deletion may be incomplete.");
            result = 3;
        } finally {
            emergencyReserve = null;
        }
        System.exit(result);
    }

    private static int run(String[] args) {
        
        if (args.length == 1 && (args[0].equals("help") || args[0].equals("--help"))) {
            printHelp();
            return 0;
        }
        AuditLog audit;
        AuditLog.Event event = AuditLog.command(args.length == 0 ? "" : args[0]);
        try {
            audit = new AuditLog(new UserStore());
            audit.record(event, AuditLog.Outcome.STARTED);
            OperationLifecycle.audit(audit, event);
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            return error("Audit logging is unavailable. No command was executed.");
        }
        int result = execute(args, audit);
        if (OperationLifecycle.stopping()) return 130;
        try (OperationLifecycle.Guard guard = OperationLifecycle.mutation()) {
            guard.check();
            audit.record(event, result == 0 ? AuditLog.Outcome.SUCCESS : AuditLog.Outcome.FAILURE);
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            System.err.println("Warning: the final audit record could not be saved. "
                + (result == 0 ? "The command completed successfully; do not repeat it automatically."
                    : "The command failed; inspect its result before retrying."));
            return 2;
        }
        return result;
    }

    private static int execute(String[] args, AuditLog audit) {
        if (args.length == 0) {
            printHelp();
            return 1;
        }
        String command = args[0];
        if (command.equals("help") || command.equals("--help")) {
            if (args.length != 1) {
                return error("The help command takes no arguments.");
            }
            printHelp();
            return 0;
        }
        int expected = switch (command) {
            case "register", "list" -> 2;
            case "encrypt", "delete" -> 3;
            case "decrypt" -> 4;
            default -> -1;
        };
        if (expected == -1) {
            return error("Unknown command. Use help for usage.");
        }
        if (args.length != expected) {
            return error("Incorrect number of arguments. Use help for usage.");
        }
        String username = args[1];
        if (!username.matches("[a-z][a-z0-9_]{2,31}")) {
            return error("Username must contain 3-32 lowercase letters, digits or "
                + "underscores, and start with a letter.");
        }
        for (int i = 2; i < args.length; i++) {
            if (args[i].isBlank() || args[i].length() > 4096
                    || args[i].chars().anyMatch(Character::isISOControl)) {
                return error("Invalid file argument.");
            }
        }
        if (System.console() == null) {
            return error("Run this program from an interactive terminal.");
        }
        if (command.equals("register")) {
            return register(username);
        }
        char[] password = null;
        try {
            UserStore users = new UserStore();
            audit.record(AuditLog.Event.AUTHENTICATION, AuditLog.Outcome.STARTED);
            boolean authenticated;
            try {
                password = PasswordInput.read();
                authenticated = users.authenticate(username, password);
            } catch (IOException | GeneralSecurityException | IllegalArgumentException
                    | IllegalStateException | SecurityException e) {
                audit.record(AuditLog.Event.AUTHENTICATION, AuditLog.Outcome.FAILURE);
                throw e;
            }
            audit.record(AuditLog.Event.AUTHENTICATION,
                authenticated ? AuditLog.Outcome.SUCCESS : AuditLog.Outcome.FAILURE);
            OperationLifecycle.check();
            if (!authenticated) {
                return error("Invalid username or password.");
            }
            FileStore files = new FileStore(users, username);
            switch (command) {
                case "list" -> {
                    List<String> ids = files.list();
                    System.out.println(ids.isEmpty() ? "No stored files." : "Stored file IDs:");
                    ids.forEach(System.out::println);
                }
                case "encrypt" -> {
                    String id = files.encrypt(Path.of(args[2]), password);
                    System.out.println("File encrypted successfully.");
                    System.out.println("File ID: " + id);
                }
                case "decrypt" -> {
                    files.decrypt(args[2], Path.of(args[3]), password);
                    System.out.println("File decrypted successfully.");
                }
                case "delete" -> {
                    files.delete(args[2], password);
                    System.out.println("Stored file overwritten and deleted.");
                }
                default -> throw new IllegalStateException();
            }
            return 0;
        } catch (FileAlreadyExistsException e) {
            return error("A destination already exists. No existing file was overwritten.");
        } catch (AEADBadTagException e) {
            return error("File integrity verification failed. No output file was created.");
        } catch (IllegalArgumentException | IllegalStateException e) {
            return error("Invalid input or cancelled password entry.");
        } catch (GeneralSecurityException e) {
            return error("The cryptographic operation could not be completed.");
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            if (command.equals("delete")) {
                return error("Deletion could not be completed. The stored file may "
                    + "have been partially overwritten; do not assume it is recoverable.");
            }
            return error("The file operation could not be completed. Check the file "
                + "location, ownership, permissions, size and available storage.");
        } finally {
            if (password != null) {
                SecretMemory.clear(password);
            }
        }
    }

    private static int register(String username) {
        char[] password = null;
        try {
            UserStore users = new UserStore();
            password = PasswordInput.readConfirmed();
            users.register(username, password);
            System.out.println("Account created successfully.");
            return 0;
        } catch (FileAlreadyExistsException e) {
            return error("That username is already registered.");
        } catch (IllegalArgumentException | IllegalStateException e) {
            return error("Registration cancelled or invalid passwords. "
                + "Use matching passwords of at least 15 characters (maximum 128 UTF-16 code units), not a blocked password or your username.");
        } catch (GeneralSecurityException e) {
            return error("Password processing failed. Account not created.");
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            return error("Account storage is unavailable or its permissions are unsafe.");
        } finally {
            if (password != null) {
                SecretMemory.clear(password);
            }
        }
    }

    private static int error(String message) {
        System.err.println("Error: " + message);
        return 1;
    }

    private static void printHelp() {
        System.out.println("Secure File Encryption and Management System");
        System.out.println("Usage: java -cp out Main COMMAND");
        System.out.println("  help (or --help)");
        System.out.println("  register USERNAME");
        System.out.println("  encrypt USERNAME SOURCE");
        System.out.println("  list USERNAME");
        System.out.println("  decrypt USERNAME FILE_ID OUTPUT");
        System.out.println("  delete USERNAME FILE_ID");
        System.out.println("Delete overwrites and removes the stored encrypted copy only.");
        System.out.println("Physical erasure from SSDs, snapshots and backups is not guaranteed.");
        System.out.println("New passwords: at least 15 characters; maximum 128 UTF-16 code units. Common passwords are blocked.");
        System.out.println("Files with multiple hard links are rejected. Private directories require 0700 and stored files 0600.");
        System.out.println("Maximum source size: 16 MiB. Original files are retained.");
        System.out.println("Paths must not contain '..' or symbolic links. "
            + "All parent directories must be trusted and not writable by other users.");
    }
}