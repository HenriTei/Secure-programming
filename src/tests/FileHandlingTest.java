import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;

/** Standalone regression suite. Uses disposable files under the real home directory. */
public final class FileHandlingTest {
    private static int passed;
    private static final char[] PASSWORD = "AuditPassword123!".toCharArray();
    private static final char[] WRONG = "DifferentPassword123!".toCharArray();
    @FunctionalInterface private interface Action { void run() throws Exception; }

    private static void check(String name, boolean condition) {
        if (!condition) throw new AssertionError(name);
        System.out.println("PASS: " + name);
        passed++;
    }

    private static void rejected(String name, Action action) throws Exception {
        try {
            action.run();
        } catch (IOException | IllegalArgumentException e) {
            check(name, true);
            return;
        }
        throw new AssertionError("Unexpectedly accepted: " + name);
    }

    public static void main(String[] args) throws Exception {
        String originalHome = System.getProperty("user.home");
        Path base = Files.createTempDirectory(Path.of(originalHome), ".sfm-tests-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        System.setProperty("user.home", base.toString());
        try {
            runTests(base);
            System.out.println("Passed " + passed + " checks.");
        } finally {
            System.setProperty("user.home", originalHome);
            Arrays.fill(PASSWORD, '\0');
            Arrays.fill(WRONG, '\0');
            // Files.walk does not follow symbolic links by default.
            try (var paths = Files.walk(base)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private static void runTests(Path base) throws Exception {
        UserStore users = new UserStore();
        users.register("alice", PASSWORD);
        users.register("bobby", PASSWORD);
        check("correct password", users.authenticate("alice", PASSWORD));
        check("wrong password", !users.authenticate("alice", WRONG));
        check("unknown user", !users.authenticate("nobody", PASSWORD));
        FileStore alice = new FileStore(users, "alice");
        FileStore bobby = new FileStore(users, "bobby");
        Path source = base.resolve("input with spaces.bin");
        byte[] data = new byte[4096];
        new Random(1).nextBytes(data);
        Files.write(source, data);
        String id = alice.encrypt(source, PASSWORD);
        Path result = base.resolve("output.bin");
        alice.decrypt(id, result, PASSWORD);
        check("binary round trip and spaces", Arrays.equals(data, Files.readAllBytes(result)));
        check("owner listing", alice.list().contains(id));
        check("other user listing", bobby.list().isEmpty());
        rejected("cross-user decrypt", () -> bobby.decrypt(id, base.resolve("bob.out"), PASSWORD));
        rejected("no overwrite", () -> alice.decrypt(id, result, PASSWORD));
        check("existing output unchanged", Arrays.equals(data, Files.readAllBytes(result)));
        check("output mode 0600", Files.getPosixFilePermissions(result).equals(
            PosixFilePermissions.fromString("rw-------")));
        Path stored = users.storageDirectory().resolve("alice.files").resolve(id + ".sfm");
        byte[] original = Files.readAllBytes(stored);
        Path copied = users.storageDirectory().resolve("bobby.files").resolve(id + ".sfm");
        Files.copy(stored, copied);
        Files.setPosixFilePermissions(copied, PosixFilePermissions.fromString("rw-------"));
        try {
            bobby.decrypt(id, base.resolve("copied.out"), PASSWORD);
            throw new AssertionError("Cross-user copy accepted");
        } catch (javax.crypto.AEADBadTagException expected) {
            check("AAD rejects copied object with same password", true);
        }
        original[original.length - 1] ^= 1;
        Files.write(stored, original);
        try {
            alice.decrypt(id, base.resolve("tampered.out"), PASSWORD);
            throw new AssertionError("Tampered object accepted");
        } catch (javax.crypto.AEADBadTagException expected) {
            check("tamper rejected before output", !Files.exists(base.resolve("tampered.out")));
        }
        original[original.length - 1] ^= 1;
        Files.write(stored, Arrays.copyOf(original, 50));
        rejected("truncated record", () -> alice.decrypt(id, base.resolve("short.out"), PASSWORD));
        Files.write(stored, Arrays.copyOf(original, original.length + 1));
        rejected("trailing data", () -> alice.decrypt(id, base.resolve("trailing.out"), PASSWORD));
        byte[] malformed = original.clone();
        Arrays.fill(malformed, 20, 24, (byte) 0x7f);
        Files.write(stored, malformed);
        rejected("malformed key length", () -> alice.decrypt(id, base.resolve("bad.out"), PASSWORD));
        Files.write(stored, original);
        rejected("invalid file ID", () -> alice.decrypt("../../bobby", result, PASSWORD));
        rejected("source traversal", () -> alice.encrypt(base.resolve("a/../input with spaces.bin"), PASSWORD));
        rejected("output traversal", () -> alice.decrypt(id, base.resolve("a/../new.out"), PASSWORD));
        Path sourceLink = base.resolve("source-link");
        Files.createSymbolicLink(sourceLink, source);
        rejected("source final symlink", () -> alice.encrypt(sourceLink, PASSWORD));
        Path parent = Files.createDirectory(base.resolve("parent"));
        Files.write(parent.resolve("source"), data);
        Path parentLink = base.resolve("parent-link");
        Files.createSymbolicLink(parentLink, parent);
        rejected("source parent symlink", () -> alice.encrypt(parentLink.resolve("source"), PASSWORD));
        rejected("output parent symlink", () -> alice.decrypt(id, parentLink.resolve("out"), PASSWORD));
        Path outputLink = base.resolve("output-link");
        Files.createSymbolicLink(outputLink, source);
        rejected("output final symlink", () -> alice.decrypt(id, outputLink, PASSWORD));
        check("symlink target unchanged", Arrays.equals(data, Files.readAllBytes(source)));
        rejected("directory source", () -> alice.encrypt(parent, PASSWORD));
        rejected("source inside vault", () -> alice.encrypt(stored, PASSWORD));
        rejected("output inside vault", () -> alice.decrypt(id, users.storageDirectory().resolve("out"), PASSWORD));
        Path shared = Files.createDirectory(base.resolve("shared"));
        Path inner = Files.createDirectory(shared.resolve("inner"));
        Files.write(inner.resolve("source"), data);
        Files.setPosixFilePermissions(shared, PosixFilePermissions.fromString("rwxrwxrwx"));
        rejected("writable ancestor source", () -> alice.encrypt(inner.resolve("source"), PASSWORD));
        rejected("writable ancestor output", () -> alice.decrypt(id, inner.resolve("out"), PASSWORD));
        Files.setPosixFilePermissions(shared, PosixFilePermissions.fromString("rwx------"));
        Files.setPosixFilePermissions(source, PosixFilePermissions.fromString("rw-rw-rw-"));
        rejected("writable source file", () -> alice.encrypt(source, PASSWORD));
        Files.setPosixFilePermissions(source, PosixFilePermissions.fromString("rw-------"));
        Files.setPosixFilePermissions(stored, PosixFilePermissions.fromString("rw-r--r--"));
        rejected("unsafe managed permissions", () -> alice.decrypt(id, base.resolve("perms.out"), PASSWORD));
        Files.setPosixFilePermissions(stored, PosixFilePermissions.fromString("rw-------"));
        for (int size : new int[]{0, CryptoSupport.MAX_PLAINTEXT_BYTES}) {
            Path input = base.resolve("size-" + size);
            byte[] contents = new byte[size];
            Files.write(input, contents);
            String fileId = alice.encrypt(input, PASSWORD);
            Path output = base.resolve("size-" + size + ".out");
            alice.decrypt(fileId, output, PASSWORD);
            check("round trip size " + size, Arrays.equals(contents, Files.readAllBytes(output)));
        }
        Path oversized = base.resolve("oversized");
        try (var channel = Files.newByteChannel(oversized,
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            channel.position(CryptoSupport.MAX_PLAINTEXT_BYTES);
            channel.write(java.nio.ByteBuffer.wrap(new byte[]{1}));
        }
        rejected("oversized source", () -> alice.encrypt(oversized, PASSWORD));
        // Deterministic check of opened-handle behaviour when its path is renamed.
        Path moving = Files.createDirectory(base.resolve("moving"));
        Files.write(moving.resolve("source"), data);
        try (SafeFileAccess.Directory opened = SafeFileAccess.openDirectory(moving, false)) {
            Files.move(moving, base.resolve("moved"));
            Files.createDirectory(moving);
            Files.write(moving.resolve("source"), new byte[]{9});
            check("read stays with opened directory after rename",
                Arrays.equals(data, opened.read("source", 8192, false)));
            rejected("publication rejects substituted directory", () -> opened.writeNew("out", data));
        }
        try (var paths = Files.walk(base)) {
            check("temporary files cleaned after normal failures", paths.noneMatch(
                p -> p.getFileName().toString().startsWith(".sfm-write-")));
        }
    }
}
