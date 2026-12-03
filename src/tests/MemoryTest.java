import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;

public final class MemoryTest {
    private static int passed;

    private static void check(String name, boolean condition) {
        if (!condition) throw new AssertionError(name);
        passed++;
        System.out.println("PASS: " + name);
    }

    private static boolean cleared(char[] value) {
        for (char item : value) if (item != 0) return false;
        return true;
    }

    public static void main(String[] args) throws Exception {
        String home = System.getProperty("user.home");
        Path base = Files.createTempDirectory(Path.of(home), ".sfm-memory-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        char[] password = "MemoryTestPassword123!".toCharArray();
        try {
            System.setProperty("user.home", base.toString());
            Path small = base.resolve("small");
            Files.write(small, new byte[] {1, 2, 3}, StandardOpenOption.CREATE_NEW);
            try (SafeFileAccess.Directory directory = SafeFileAccess.openDirectory(base, false)) {
                check("small read returns only actual bytes", Arrays.equals(new byte[] {1, 2, 3},
                    directory.read("small", CryptoSupport.MAX_PLAINTEXT_BYTES, false)));
                Files.createFile(base.resolve("empty"));
                check("empty read uses empty result", directory.read("empty", 0, false).length == 0);
                boolean rejected = false;
                try { directory.read("small", 2, false); }
                catch (java.io.IOException e) { rejected = true; }
                check("bounded read rejects oversized input", rejected);
                Path large = base.resolve("large");
                try (FileChannel channel = FileChannel.open(large, StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE)) {
                    channel.position(CryptoSupport.MAX_PLAINTEXT_BYTES - 1);
                    channel.write(ByteBuffer.wrap(new byte[1]));
                }
                byte[] result = directory.read("large", CryptoSupport.MAX_PLAINTEXT_BYTES, false);
                check("maximum read succeeds with 32 MiB heap without duplicate full buffer",
                    result.length == CryptoSupport.MAX_PLAINTEXT_BYTES && result[result.length - 1] == 0);
                Arrays.fill(result, (byte) 0);
            }
            UserStore users = new UserStore();
            byte[] salt = PasswordHasher.createSalt();
            byte[] hash = PasswordHasher.hash(password, salt);
            String legacy = "version=1\nalgorithm=PBKDF2WithHmacSHA256\niterations=600000\nsalt="
                + Base64.getEncoder().encodeToString(salt) + "\nhash="
                + Base64.getEncoder().encodeToString(hash) + "\n";
            Path account = users.storageDirectory().resolve("alice.account");
            Files.writeString(account, legacy, StandardOpenOption.CREATE_NEW);
            Files.setPosixFilePermissions(account, PosixFilePermissions.fromString("rw-------"));
            check("existing account format still authenticates", users.authenticate("alice", password));
            check("authentication preserves caller-owned password", password[0] == 'M');
            users.register("bobby", password);
            check("new account format authenticates", users.authenticate("bobby", password));
            Files.writeString(account, legacy + "extra");
            boolean rejected = false;
            try { users.authenticate("alice", password); }
            catch (java.io.IOException e) { rejected = true; }
            check("account trailing bytes rejected", rejected);
            Files.writeString(account, legacy.replaceFirst("hash=.", "hash=!"));
            rejected = false;
            try { users.authenticate("alice", password); }
            catch (java.io.IOException e) { rejected = true; }
            check("malformed account encoding rejected", rejected);
            Arrays.fill(hash, (byte) 0);
            byte[] key = CryptoSupport.createFileKey();
            byte[] plain = new byte[] {42, 0, 99};
            byte[] context = "memory-test".getBytes(StandardCharsets.US_ASCII);
            byte[] cipher = CryptoSupport.encrypt(plain, key, context);
            check("encryption retains nonce and tag layout", cipher.length == plain.length + 28);
            check("crypto round trip unchanged", Arrays.equals(plain, CryptoSupport.decrypt(cipher, key, context)));
            check("crypto preserves caller-owned plaintext", plain[0] == 42);
            cipher[cipher.length - 1] ^= 1;
            rejected = false;
            try { CryptoSupport.decrypt(cipher, key, context); }
            catch (javax.crypto.AEADBadTagException e) { rejected = true; }
            check("bad authentication tag returns no plaintext", rejected);
            Arrays.fill(key, (byte) 0);
            char[] first = new char[] {'a', 'b'};
            char[] second = new char[] {'a', 'b'};
            check("tracking does not copy password", SecretMemory.track(first) == first);
            SecretMemory.track(second);
            SecretMemory.clear(first);
            check("normal cleanup wipes password", cleared(first));
            check("equal passwords tracked by identity", second[0] == 'a');
            char[] confirmation = SecretMemory.track(new char[] {'c', 'd'});
            Thread shutdown = new Thread(SecretMemory::clearAll);
            shutdown.start();
            shutdown.join();
            check("shutdown clears password waiting for confirmation", cleared(second));
            check("shutdown clears confirmation", cleared(confirmation));
            char[] late = new char[] {'x'};
            rejected = false;
            try { SecretMemory.track(late); }
            catch (IllegalStateException e) { rejected = true; }
            check("password arriving after shutdown rejected and wiped", rejected && cleared(late));
            SecretMemory.clear(first);
            SecretMemory.clear(null);
            check("repeated cleanup and null are safe", SecretMemory.track(null) == null);
            System.out.println("Passed " + passed + " memory checks.");
        } finally {
            Arrays.fill(password, '\0');
            System.setProperty("user.home", home);
            try (var paths = Files.walk(base)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
            }
        }
    }
}
