public class Main {
    public static void main(String[] args) {
        System.exit(run(args));
    }

    private static int run(String[] args) {
        if (args.length == 0) {
            printHelp();
            return 1;
        }

        String command = args[0];

        if (command.equals("help")) {
            if (args.length != 1) {
                return error("The help command takes no arguments.");
            }
            printHelp();
            return 0;
        }

        int expectedArguments = switch (command) {
            case "register", "list" -> 2;
            case "encrypt", "delete" -> 3;
            case "decrypt" -> 4;
            default -> -1;
        };

        if (expectedArguments == -1) {
            return error("Unknown command. Use help to see available commands.");
        }

        if (args.length != expectedArguments) {
            return error("Incorrect number of arguments. Use help for usage.");
        }

        String username = args[1];

        // A simple username policy for this project.
        if (!username.matches("[a-z][a-z0-9_]{2,31}")) {
            return error(
                "Username must contain 3–32 lowercase letters, digits or "
                + "underscores, and start with a letter."
            );
        }

        for (int i = 2; i < args.length; i++) {
            if (args[i].isBlank()) {
                return error("File arguments cannot be empty or blank.");
            }
            if (args[i].length() > 4096) {
                return error("A file argument is too long.");
            }
        }
            if (command.equals("register")) {
                char[] password = null;

                try {
                    UserStore users = new UserStore();
                    password = PasswordInput.readConfirmed();

                    users.register(username, password);

                    System.out.println("Account created successfully.");
                    return 0;

                } catch (java.nio.file.FileAlreadyExistsException e) {
                    return error("That username is already registered.");

                } catch (IllegalArgumentException | IllegalStateException e) {
                    return error(e.getMessage());

                } catch (java.security.GeneralSecurityException e) {
                    return error(
                        "Password processing failed. Account not created."
                    );

                } catch (java.io.IOException | UnsupportedOperationException e) {
                    return error(
                        "Account storage is unavailable or its permissions are unsafe."
                    );

                } finally {
                    if (password != null) {
                        java.util.Arrays.fill(password, '\0');
                    }
                }
            }
                char[] password = null;

        try {
            UserStore users = new UserStore();
            password = PasswordInput.read();

            if (!users.authenticate(username, password)) {
                return error("Invalid username or password.");
            }
            if (command.equals("list")) {
                FileStore files = new FileStore(users, username);
                java.util.List<String> fileIds = files.list();

                if (fileIds.isEmpty()) {
                    System.out.println("No stored files.");
                } else {
                    System.out.println("Stored file IDs:");

                    for (String fileId : fileIds) {
                        System.out.println(fileId);
                    }
                }

                return 0;
            }
            if (command.equals("decrypt")) {
                FileStore files = new FileStore(users, username);

                try {
                    files.decrypt(
                        args[2],
                        java.nio.file.Path.of(args[3]),
                        password
                    );

                } catch (java.nio.file.FileAlreadyExistsException e) {
                    return error(
                        "Output already exists. Choose a new output filename."
                    );

                } catch (javax.crypto.AEADBadTagException e) {
                    return error(
                        "File integrity verification failed. "
                        + "No output file was created."
                    );
                }

                System.out.println("File decrypted successfully.");
                return 0;
            }
            if (command.equals("encrypt")) {
                FileStore files = new FileStore(users, username);

                String fileId = files.encrypt(
                    java.nio.file.Path.of(args[2]),
                    password
                );

                System.out.println("File encrypted successfully.");
                System.out.println("File ID: " + fileId);
                return 0;
            }

            System.err.println(
                "Authentication successful. "
                + "This file operation is not implemented yet."
            );
            return 2;
        
        } catch (IllegalArgumentException | IllegalStateException e) {
            return error(e.getMessage());

        } catch (java.security.GeneralSecurityException e) {
            return error(
                "The cryptographic operation could not be completed."
            );

        } catch (java.io.IOException | UnsupportedOperationException e) {
            return error(
                "The operation failed. Check the file path, "
                + "permissions, and available storage."
            );

        } finally {
            if (password != null) {
                java.util.Arrays.fill(password, '\0');
            }
        }
    }

    private static int error(String message) {
        System.err.println("Error: " + message);
        return 1;
    }

    private static void printHelp() {
        System.out.println("Secure File Encryption and Management System");
        System.out.println();
        System.out.println("Usage: java -cp out Main COMMAND");
        System.out.println();
        System.out.println("  help");
        System.out.println("  register USERNAME");
        System.out.println("  encrypt USERNAME SOURCE");
        System.out.println("  list USERNAME");
        System.out.println("  decrypt USERNAME FILE_ID OUTPUT");
        System.out.println("  delete USERNAME FILE_ID");
        System.out.println();
        System.out.println(
            "Currently implemented: help, register, encrypt, list, and decrypt."
        );
        System.out.println(
            "Maximum source file size: 16 MiB. Original files are retained."
        );
    }
}
