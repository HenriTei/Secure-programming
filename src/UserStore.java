import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Set;

public final class UserStore {
    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
        PosixFilePermissions.fromString("rwx------");

    private final Path directory;

    public UserStore() throws IOException {
        Path home = Path.of(System.getProperty("user.home")).toRealPath();

        UserPrincipal currentUser = home.getFileSystem()
            .getUserPrincipalLookupService()
            .lookupPrincipalByName(System.getProperty("user.name"));

        PosixFileAttributes homeAttributes = Files.readAttributes(
            home, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS
        );

        if (!homeAttributes.owner().equals(currentUser)
                || homeAttributes.permissions().contains(
                    PosixFilePermission.GROUP_WRITE)
                || homeAttributes.permissions().contains(
                    PosixFilePermission.OTHERS_WRITE)) {
            throw new IOException("Unsafe home directory.");
        }

        directory = home.resolve(".secure-file-manager");

        try {
            Files.createDirectory(
                directory,
                PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS)
            );
        } catch (FileAlreadyExistsException e) {
            
        }

        PosixFileAttributes attributes = Files.readAttributes(
            directory, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS
        );

        if (!attributes.isDirectory()
                || !attributes.owner().equals(currentUser)
                || !attributes.permissions().equals(DIRECTORY_PERMISSIONS)) {
            throw new IOException("Unsafe application directory.");
        }
    }

    private static final byte[] ACCOUNT_PREFIX = ("version=1\n"
        + "algorithm=PBKDF2WithHmacSHA256\n"
        + "iterations=" + PasswordHasher.ITERATIONS + "\nsalt=")
        .getBytes(StandardCharsets.US_ASCII);
    private static final byte[] HASH_PREFIX = "\nhash=".getBytes(StandardCharsets.US_ASCII);

    public void register(String username, char[] password)
            throws IOException, GeneralSecurityException {
        validateUsername(username);
        PasswordPolicy.validateNew(username, password);
        byte[] salt = PasswordHasher.createSalt();
        byte[] hash = null;
        byte[] encodedSalt = null;
        byte[] encodedHash = null;
        byte[] record = null;
        try {
            hash = PasswordHasher.hash(password, salt);
            encodedSalt = Base64.getEncoder().encode(salt);
            encodedHash = Base64.getEncoder().encode(hash);
            record = java.nio.ByteBuffer.allocate(ACCOUNT_PREFIX.length
                    + encodedSalt.length + HASH_PREFIX.length + encodedHash.length + 1)
                .put(ACCOUNT_PREFIX).put(encodedSalt).put(HASH_PREFIX).put(encodedHash)
                .put((byte) '\n').array();
            try (SafeFileAccess.Directory parent = SafeFileAccess.openDirectory(directory, true)) {
                parent.writeNew(username + ".account", record);
            }
        } finally {
            wipe(hash);
            wipe(salt);
            wipe(encodedSalt);
            wipe(encodedHash);
            wipe(record);
        }
    }

    public boolean authenticate(String username, char[] password)
            throws IOException, GeneralSecurityException {
        validateUsername(username);
        if (password == null || password.length < 10 || password.length > 128) return false;
        byte[] contents = null;
        byte[] encodedSalt = null;
        byte[] encodedHash = null;
        byte[] salt = null;
        byte[] expectedHash = null;
        try {
            try (SafeFileAccess.Directory parent = SafeFileAccess.openDirectory(directory, true)) {
                contents = parent.readSingleLink(username + ".account", 1024, true);
            } catch (java.nio.file.NoSuchFileException e) {
                PasswordHasher.verify(password, new byte[PasswordHasher.SALT_BYTES],
                    new byte[PasswordHasher.HASH_BYTES]);
                return false;
            }
            int saltStart = ACCOUNT_PREFIX.length;
            int hashPrefixStart = saltStart + 24;
            int hashStart = hashPrefixStart + HASH_PREFIX.length;
            if (contents.length != hashStart + 44 + 1
                    || contents[contents.length - 1] != '\n') {
                throw new IOException("Invalid account record.");
            }
            for (int i = 0; i < ACCOUNT_PREFIX.length; i++) {
                if (contents[i] != ACCOUNT_PREFIX[i]) throw new IOException("Invalid account record.");
            }
            for (int i = 0; i < HASH_PREFIX.length; i++) {
                if (contents[hashPrefixStart + i] != HASH_PREFIX[i]) {
                    throw new IOException("Invalid account record.");
                }
            }
            encodedSalt = Arrays.copyOfRange(contents, saltStart, hashPrefixStart);
            encodedHash = Arrays.copyOfRange(contents, hashStart, contents.length - 1);
            try {
                salt = Base64.getDecoder().decode(encodedSalt);
                expectedHash = Base64.getDecoder().decode(encodedHash);
            } catch (IllegalArgumentException e) {
                throw new IOException("Invalid account encoding.");
            }
            if (salt.length != PasswordHasher.SALT_BYTES
                    || expectedHash.length != PasswordHasher.HASH_BYTES) {
                throw new IOException("Invalid account record.");
            }
            return PasswordHasher.verify(password, salt, expectedHash);
        } finally {
            wipe(contents);
            wipe(encodedSalt);
            wipe(encodedHash);
            wipe(salt);
            wipe(expectedHash);
        }
    }

    private static void validateUsername(String username) {
        if (username == null || !username.matches("[a-z][a-z0-9_]{2,31}")) {
            throw new IllegalArgumentException("Invalid username.");
        }
    }

    private static void wipe(byte[] bytes) {
        if (bytes != null) Arrays.fill(bytes, (byte) 0);
    }

    Path storageDirectory() {
        return directory;
    }
}