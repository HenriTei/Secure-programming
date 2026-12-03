import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.util.*;

public final class DeleteTest {
    private static int passed;
    @FunctionalInterface private interface Action { void run() throws Exception; }
    private static void check(String name, boolean ok) {
        if (!ok) throw new AssertionError(name);
        System.out.println("PASS: " + name);
        passed++;
    }
    private static void rejected(String name, Action action) throws Exception {
        try { action.run(); }
        catch (IOException | GeneralSecurityException | IllegalArgumentException e) {
            check(name, true);
            return;
        }
        throw new AssertionError("Unexpectedly accepted: " + name);
    }
    public static void main(String[] args) throws Exception {
        String home = System.getProperty("user.home");
        Path base = Files.createTempDirectory(Path.of(home), ".sfm-delete-tests-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        char[] password = "DeleteTestPassword123!".toCharArray();
        char[] wrong = "WrongPassword123!".toCharArray();
        System.setProperty("user.home", base.toString());
        try {
            UserStore users = new UserStore();
            users.register("alice", password);
            users.register("bobby", password);
            FileStore alice = new FileStore(users, "alice");
            FileStore bobby = new FileStore(users, "bobby");
            Path source = base.resolve("source");
            byte[] original = new byte[]{1, 2, 3, 4};
            Files.write(source, original);
            String id = alice.encrypt(source, password);
            Path stored = users.storageDirectory().resolve("alice.files").resolve(id + ".sfm");
            byte[] ciphertext = Files.readAllBytes(stored);
            rejected("delete wrong password", () -> alice.delete(id, wrong));
            check("wrong password leaves ciphertext unchanged",
                Arrays.equals(ciphertext, Files.readAllBytes(stored)));
            rejected("delete another user's ID", () -> bobby.delete(id, password));
            check("cross-user attempt leaves ciphertext unchanged",
                Arrays.equals(ciphertext, Files.readAllBytes(stored)));
            rejected("delete traversal ID", () -> alice.delete("../" + id, password));
            rejected("delete null ID", () -> alice.delete(null, password));
            Path alias = base.resolve("hard-link");
            Files.createLink(alias, stored);
            rejected("delete hard-linked file", () -> alice.delete(id, password));
            check("hard-link target unchanged", Arrays.equals(ciphertext, Files.readAllBytes(alias)));
            Files.delete(alias);
            Files.setPosixFilePermissions(stored, PosixFilePermissions.fromString("rw-r--r--"));
            rejected("delete unsafe permissions", () -> alice.delete(id, password));
            Files.setPosixFilePermissions(stored, PosixFilePermissions.fromString("rw-------"));
            Files.delete(stored);
            Files.createSymbolicLink(stored, source);
            rejected("delete symlink", () -> alice.delete(id, password));
            check("delete symlink preserves target", Arrays.equals(original, Files.readAllBytes(source)));
            Files.delete(stored);
            Files.createDirectory(stored);
            rejected("delete directory", () -> alice.delete(id, password));
            Files.delete(stored);
            Files.write(stored, ciphertext);
            Files.setPosixFilePermissions(stored, PosixFilePermissions.fromString("rw-------"));
            // Linux keeps an open descriptor usable after unlink, so inspect the
            // actual overwritten bytes without creating a second hard link.
            try (FileChannel observer = FileChannel.open(stored, StandardOpenOption.READ)) {
                alice.delete(id, password);
                check("owner delete removes directory entry", !Files.exists(stored));
                ByteBuffer bytes = ByteBuffer.allocate(ciphertext.length);
                while (bytes.hasRemaining() && observer.read(bytes) != -1) { }
                check("live file bytes overwritten before unlink",
                    bytes.position() == ciphertext.length
                    && Arrays.equals(bytes.array(), new byte[ciphertext.length]));
            }
            check("deleted ID absent from listing", !alice.list().contains(id));
            check("delete retains original plaintext", Arrays.equals(original, Files.readAllBytes(source)));
            rejected("repeat delete fails", () -> alice.delete(id, password));
            String damagedId = UUID.randomUUID().toString();
            Path damaged = stored.resolveSibling(damagedId + ".sfm");
            Files.write(damaged, new byte[]{8, 9});
            Files.setPosixFilePermissions(damaged, PosixFilePermissions.fromString("rw-------"));
            alice.delete(damagedId, password);
            check("owner can delete damaged record", !Files.exists(damaged));
            String hugeId = UUID.randomUUID().toString();
            Path huge = stored.resolveSibling(hugeId + ".sfm");
            try (FileChannel file = FileChannel.open(huge,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                file.position(CryptoSupport.MAX_PLAINTEXT_BYTES + 116);
                file.write(ByteBuffer.wrap(new byte[]{1}));
            }
            Files.setPosixFilePermissions(huge, PosixFilePermissions.fromString("rw-------"));
            rejected("oversized deletion rejected", () -> alice.delete(hugeId, password));
            check("oversized record preserved", Files.size(huge) == CryptoSupport.MAX_PLAINTEXT_BYTES + 117L);
            System.out.println("Passed " + passed + " deletion checks.");
        } finally {
            System.setProperty("user.home", home);
            Arrays.fill(password, '\0');
            Arrays.fill(wrong, '\0');
            try (var paths = Files.walk(base)) {
                for (Path p : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }
    }
}

