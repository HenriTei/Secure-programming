import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;

public final class PolicyPermissionsTest {
    private static int passed;
    private static final char[] PASSWORD = "silver clouds above a quiet lake".toCharArray();
    @FunctionalInterface private interface Action { void run() throws Exception; }

    private static void check(String name, boolean condition) {
        if (!condition) throw new AssertionError(name);
        System.out.println("PASS: " + name);
        passed++;
    }

    private static void rejected(String name, Action action) throws Exception {
        try { action.run(); }
        catch (IOException | IllegalArgumentException e) { check(name, true); return; }
        throw new AssertionError("Unexpectedly accepted: " + name);
    }

    private static void mode(Path path, String value) throws IOException {
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(value));
    }

    private static boolean hasMode(Path path, String value) throws IOException {
        return Files.getPosixFilePermissions(path).equals(PosixFilePermissions.fromString(value));
    }

    public static void main(String[] args) throws Exception {
        String home = System.getProperty("user.home");
        Path base = Files.createTempDirectory(Path.of(home), ".sfm-policy-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        char[] legacyPassword = "LegacyPass1!".toCharArray();
        try {
            System.setProperty("user.home", base.toString());
            check("14-character new password rejected", !PasswordPolicy.validNewLength("abcdefghijklmN".toCharArray()));
            PasswordPolicy.validateNew("alice", "CloudsOverBay15!".toCharArray());
            check("15-character password accepted", true);
            PasswordPolicy.validateNew("alice", PASSWORD);
            check("spaces and lowercase passphrase accepted without composition rules", true);
            PasswordPolicy.validateNew("alice", "Clouds-".concat("x".repeat(121)).toCharArray());
            check("128 UTF-16 units accepted", true);
            check("129 UTF-16 units rejected", !PasswordPolicy.validNewLength("x".repeat(129).toCharArray()));
            check("supplementary characters counted as code points", !PasswordPolicy.validNewLength("😀".repeat(14).toCharArray()));
            PasswordPolicy.validateNew("alice", "😀".repeat(15).toCharArray());
            check("15 supplementary characters accepted", true);
            check("unpaired surrogate rejected", !PasswordPolicy.validNewLength(("a".repeat(15) + '\uD800').toCharArray()));
            rejected("common breached password rejected", () -> PasswordPolicy.validateNew("alice", "123456789123456789".toCharArray()));
            rejected("username as password rejected", () -> PasswordPolicy.validateNew("longaccountname", "LONGACCOUNTNAME".toCharArray()));
            UserStore users = new UserStore();
            rejected("registration enforces length without CLI", () -> users.register("shortuser", legacyPassword));
            rejected("registration enforces blocklist without CLI", () -> users.register("weakuser", "123456789123456789".toCharArray()));
            Path root = users.storageDirectory();
            check("rejected registration creates no account", !Files.exists(root.resolve("shortuser.account")) && !Files.exists(root.resolve("weakuser.account")));
            users.register("alice", PASSWORD);
            Path account = root.resolve("alice.account");
            check("storage directory is 0700", hasMode(root, "rwx------"));
            check("account file is 0600", hasMode(account, "rw-------"));
            String record = Files.readString(account);
            check("account stores hash rather than plaintext password", record.contains("hash=") && !record.contains(new String(PASSWORD)));
            check("OS owner can read account file by design", Files.isReadable(account));
            check("OS owner can write account file by design", Files.isWritable(account));
            for (String unsafe : new String[] {"rw-r-----", "rw-r--r--", "rw-rw-rw-", "r--------"}) {
                mode(account, unsafe);
                try { rejected("unsafe account mode " + unsafe + " rejected", () -> users.authenticate("alice", PASSWORD)); }
                finally { mode(account, "rw-------"); }
            }
            mode(root, "rwxr-xr-x");
            try { rejected("unsafe application directory rejected", UserStore::new); }
            finally { mode(root, "rwx------"); }
            byte[] salt = PasswordHasher.createSalt();
            byte[] hash = PasswordHasher.hash(legacyPassword, salt);
            String legacy = "version=1\nalgorithm=PBKDF2WithHmacSHA256\niterations=600000\nsalt="
                + Base64.getEncoder().encodeToString(salt) + "\nhash=" + Base64.getEncoder().encodeToString(hash) + "\n";
            Path legacyAccount = root.resolve("legacy.account");
            Files.writeString(legacyAccount, legacy, StandardOpenOption.CREATE_NEW);
            mode(legacyAccount, "rw-------");
            Arrays.fill(hash, (byte) 0);
            check("existing short password still authenticates", users.authenticate("legacy", legacyPassword));
            FileStore files = new FileStore(users, "alice");
            Path vault = root.resolve("alice.files");
            check("user vault directory is 0700", hasMode(vault, "rwx------"));
            Path source = base.resolve("source");
            Files.writeString(source, "permission test plaintext", StandardOpenOption.CREATE_NEW);
            mode(source, "rw-------");
            String id = files.encrypt(source, PASSWORD);
            Path stored = vault.resolve(id + ".sfm");
            check("ciphertext file is 0600", hasMode(stored, "rw-------"));
            Path output = base.resolve("restored");
            files.decrypt(id, output, PASSWORD);
            check("decrypted output is 0600", hasMode(output, "rw-------"));
            FileStore legacyFiles = new FileStore(users, "legacy");
            String legacyId = legacyFiles.encrypt(source, legacyPassword);
            legacyFiles.decrypt(legacyId, base.resolve("legacy-output"), legacyPassword);
            check("legacy password still encrypts and decrypts", Files.mismatch(source, base.resolve("legacy-output")) == -1);
            mode(stored, "rw-r--r--");
            try {
                rejected("unsafe ciphertext cannot be listed", files::list);
                rejected("unsafe ciphertext cannot be decrypted", () -> files.decrypt(id, base.resolve("unsafe-output"), PASSWORD));
                check("unsafe ciphertext creates no output", !Files.exists(base.resolve("unsafe-output")));
            } finally { mode(stored, "rw-------"); }
            mode(vault, "rwxr-xr-x");
            try { rejected("unsafe vault directory rejected", files::list); }
            finally { mode(vault, "rwx------"); }
            Path alias = base.resolve("alias");
            Files.createLink(alias, source);
            try { rejected("ordinary hard-linked source rejected", () -> files.encrypt(alias, PASSWORD)); }
            finally { Files.delete(alias); }
            byte[] originalAccount = Files.readAllBytes(account);
            Files.createLink(alias, account);
            try {
                rejected("external hard link to account cannot be encrypted", () -> files.encrypt(alias, PASSWORD));
                rejected("hard-linked account cannot authenticate", () -> users.authenticate("alice", PASSWORD));
                check("linked account contents remain unchanged", Arrays.equals(originalAccount, Files.readAllBytes(account)));
            } finally { Files.delete(alias); Arrays.fill(originalAccount, (byte) 0); }
            check("authentication resumes after extra link removed", users.authenticate("alice", PASSWORD));
            Files.createSymbolicLink(alias, account);
            try { rejected("account symlink source rejected", () -> files.encrypt(alias, PASSWORD)); }
            finally { Files.delete(alias); }
            Files.createLink(alias, stored);
            try {
                rejected("hard-linked ciphertext cannot be listed", files::list);
                rejected("hard-linked ciphertext cannot be decrypted", () -> files.decrypt(id, base.resolve("linked-output"), PASSWORD));
            } finally { Files.delete(alias); }
            AuditLog audit = new AuditLog(users);
            audit.record(AuditLog.Event.LIST, AuditLog.Outcome.STARTED);
            Path log = root.resolve("audit.jsonl");
            check("audit log is 0600", hasMode(log, "rw-------"));
            mode(log, "rw-r--r--");
            try { rejected("unsafe audit mode rejected", () -> audit.record(AuditLog.Event.LIST, AuditLog.Outcome.SUCCESS)); }
            finally { mode(log, "rw-------"); }
            mode(source, "rw-r--r--");
            check("owner-controlled readable source remains accepted", files.encrypt(source, PASSWORD) != null);
            mode(source, "rw-rw----");
            try { rejected("group-writable source rejected", () -> files.encrypt(source, PASSWORD)); }
            finally { mode(source, "rw-------"); }
            check("normal owner round trip remains intact", Files.mismatch(source, output) == -1);
            System.out.println("Passed " + passed + " policy and permissions checks.");
        } finally {
            Arrays.fill(PASSWORD, '\0');
            Arrays.fill(legacyPassword, '\0');
            System.setProperty("user.home", home);
            try (var paths = Files.walk(base)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
            }
        }
    }
}
