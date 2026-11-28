import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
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

    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
        PosixFilePermissions.fromString("rw-------");

    private final Path directory;

    public UserStore() throws IOException {
        Path home = Path.of(System.getProperty("user.home")).toRealPath();

        UserPrincipal currentUser = home.getFileSystem()
            .getUserPrincipalLookupService()
            .lookupPrincipalByName(System.getProperty("user.name"));

        PosixFileAttributes homeAttributes = Files.readAttributes(
            home, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS
        );

        // Other OS users must not be able to replace our storage directory.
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
            // Existing storage is accepted only after validation below.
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

    public void register(String username, char[] password)
            throws IOException, GeneralSecurityException {

        // Validate here too, so this class is safe to call independently.
        if (username == null
                || !username.matches("[a-z][a-z0-9_]{2,31}")) {
            throw new IllegalArgumentException("Invalid username.");
        }

        Path account = directory.resolve(username + ".account");
        byte[] salt = PasswordHasher.createSalt();
        byte[] hash = PasswordHasher.hash(password, salt);
        Path temporary = null;

        try {
            Base64.Encoder encoder = Base64.getEncoder();

            String record =
                "version=1\n"
                + "algorithm=PBKDF2WithHmacSHA256\n"
                + "iterations=" + PasswordHasher.ITERATIONS + "\n"
                + "salt=" + encoder.encodeToString(salt) + "\n"
                + "hash=" + encoder.encodeToString(hash) + "\n";

            temporary = Files.createTempFile(
                directory,
                ".registration-",
                ".tmp",
                PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS)
            );

            Files.writeString(
                temporary,
                record,
                StandardCharsets.UTF_8,
                StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING,
                LinkOption.NOFOLLOW_LINKS
            );

            // Publish the completed record without overwriting an account.
            // On our Linux filesystem, an existing name makes this fail.
            Files.createLink(account, temporary);
        } finally {
            Arrays.fill(hash, (byte) 0);

            if (temporary != null) {
                try {
                    Files.deleteIfExists(temporary);
                } catch (IOException e) {
                    System.err.println(
                        "Warning: a temporary registration file "
                        + "could not be removed."
                    );
                }
            }
        }
    }
}