import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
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
import java.util.Set;
import java.util.UUID;

public final class FileStore {
    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
        PosixFilePermissions.fromString("rwx------");

    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
        PosixFilePermissions.fromString("rw-------");

    // Identifies version 1 of our encrypted-file format: "SFM1".
    private static final int FORMAT_MAGIC = 0x53464D31;

    private final Path applicationDirectory;
    private final Path userDirectory;
    private final String username;

    // Main must authenticate the user before constructing this object.
    public FileStore(UserStore users, String username) throws IOException {
        if (username == null
                || !username.matches("[a-z][a-z0-9_]{2,31}")) {
            throw new IllegalArgumentException("Invalid username.");
        }

        this.username = username;
        applicationDirectory = users.storageDirectory();
        userDirectory = applicationDirectory.resolve(username + ".files");

        try {
            Files.createDirectory(
                userDirectory,
                PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS)
            );
        } catch (FileAlreadyExistsException e) {
            // Validate the existing directory below.
        }

        UserPrincipal owner = Files.getOwner(
            applicationDirectory, LinkOption.NOFOLLOW_LINKS
        );

        PosixFileAttributes attributes = Files.readAttributes(
            userDirectory,
            PosixFileAttributes.class,
            LinkOption.NOFOLLOW_LINKS
        );

        if (!attributes.isDirectory()
                || !attributes.owner().equals(owner)
                || !attributes.permissions().equals(DIRECTORY_PERMISSIONS)) {
            throw new IOException("Unsafe user storage directory.");
        }
    }

    public String encrypt(Path source, char[] password)
            throws IOException, GeneralSecurityException {

        byte[] plaintext = null;
        byte[] fileKey = null;
        byte[] wrappingKey = null;
        Path temporary = null;

        try {
            plaintext = readSource(source);

            String fileId = UUID.randomUUID().toString();
            byte[] salt = CryptoSupport.createSalt();

            fileKey = CryptoSupport.createFileKey();
            wrappingKey = CryptoSupport.deriveWrappingKey(password, salt);

            byte[] protectedKey = CryptoSupport.encrypt(
                fileKey,
                wrappingKey,
                context(fileId, "key")
            );

            byte[] encryptedContents = CryptoSupport.encrypt(
                plaintext,
                fileKey,
                context(fileId, "data")
            );

            temporary = Files.createTempFile(
                userDirectory,
                ".encrypt-",
                ".tmp",
                PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS)
            );

            try (DataOutputStream output = new DataOutputStream(
                    Files.newOutputStream(
                        temporary,
                        StandardOpenOption.WRITE,
                        StandardOpenOption.TRUNCATE_EXISTING,
                        LinkOption.NOFOLLOW_LINKS))) {

                output.writeInt(FORMAT_MAGIC);
                output.write(salt);

                output.writeInt(protectedKey.length);
                output.write(protectedKey);

                output.writeInt(encryptedContents.length);
                output.write(encryptedContents);
            }

            Path destination = userDirectory.resolve(fileId + ".sfm");

            // Publish the complete file without overwriting an existing name.
            Files.createLink(destination, temporary);

            return fileId;

        } finally {
            if (plaintext != null) {
                Arrays.fill(plaintext, (byte) 0);
            }

            if (fileKey != null) {
                Arrays.fill(fileKey, (byte) 0);
            }

            if (wrappingKey != null) {
                Arrays.fill(wrappingKey, (byte) 0);
            }

            if (temporary != null) {
                try {
                    Files.deleteIfExists(temporary);
                } catch (IOException e) {
                    System.err.println(
                        "Warning: a temporary encrypted file "
                        + "could not be removed."
                    );
                }
            }
        }
    }
    public java.util.List<String> list() throws IOException {
        java.util.List<String> fileIds = new java.util.ArrayList<>();

        UserPrincipal owner = Files.getOwner(
            userDirectory, LinkOption.NOFOLLOW_LINKS
        );

        int entriesChecked = 0;

        try (java.nio.file.DirectoryStream<Path> entries =
                Files.newDirectoryStream(userDirectory)) {

            for (Path entry : entries) {
                if (++entriesChecked > 10_000) {
                    throw new IOException(
                        "Storage contains too many entries to list."
                    );
                }

                String filename = entry.getFileName().toString();

                // Ignore temporary files and unrelated filenames.
                if (!filename.matches(
                        "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                        + "[0-9a-f]{4}-[0-9a-f]{12}\\.sfm")) {
                    continue;
                }

                PosixFileAttributes attributes = Files.readAttributes(
                    entry,
                    PosixFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS
                );

                if (!attributes.isRegularFile()
                        || !attributes.owner().equals(owner)
                        || !attributes.permissions().equals(FILE_PERMISSIONS)) {
                    throw new IOException("Unsafe stored file.");
                }

                fileIds.add(filename.substring(0, filename.length() - 4));
            }

        } catch (java.nio.file.DirectoryIteratorException e) {
            throw e.getCause();
        }

        java.util.Collections.sort(fileIds);
        return fileIds;
    }
        public void decrypt(String fileId, Path output, char[] password)
            throws IOException, GeneralSecurityException {

        if (fileId == null || !fileId.matches(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                + "[0-9a-f]{4}-[0-9a-f]{12}")) {
            throw new IllegalArgumentException("Invalid file ID.");
        }

        // Look only inside the authenticated user's storage directory.
        Path storedFile = userDirectory.resolve(fileId + ".sfm");

        UserPrincipal owner = Files.getOwner(
            userDirectory, LinkOption.NOFOLLOW_LINKS
        );

        PosixFileAttributes attributes = Files.readAttributes(
            storedFile,
            PosixFileAttributes.class,
            LinkOption.NOFOLLOW_LINKS
        );

        if (!attributes.isRegularFile()
                || !attributes.owner().equals(owner)
                || !attributes.permissions().equals(FILE_PERMISSIONS)) {
            throw new IOException("Unsafe stored file.");
        }

        // Version 1 adds 116 bytes of headers and encryption overhead.
        if (attributes.size() < 116
                || attributes.size() >
                    CryptoSupport.MAX_PLAINTEXT_BYTES + 116L) {
            throw new IOException("Invalid stored file size.");
        }

        byte[] salt = new byte[CryptoSupport.SALT_BYTES];
        byte[] protectedKey;
        byte[] encryptedContents;

        try (java.io.DataInputStream input = new java.io.DataInputStream(
                Files.newInputStream(
                    storedFile,
                    StandardOpenOption.READ,
                    LinkOption.NOFOLLOW_LINKS))) {

            if (input.readInt() != FORMAT_MAGIC) {
                throw new IOException("Unsupported stored file format.");
            }

            input.readFully(salt);

            // 32-byte key + 12-byte nonce + 16-byte authentication tag.
            int protectedKeyLength = input.readInt();

            if (protectedKeyLength != 60) {
                throw new IOException("Invalid protected key size.");
            }

            protectedKey = new byte[protectedKeyLength];
            input.readFully(protectedKey);

            int encryptedLength = input.readInt();

            if (encryptedLength < 28
                    || encryptedLength >
                        CryptoSupport.MAX_PLAINTEXT_BYTES + 28) {
                throw new IOException("Invalid encrypted content size.");
            }

            encryptedContents = new byte[encryptedLength];
            input.readFully(encryptedContents);

            if (input.read() != -1) {
                throw new IOException("Unexpected trailing data.");
            }
        }

        byte[] wrappingKey = null;
        byte[] fileKey = null;
        byte[] plaintext = null;

        try {
            wrappingKey = CryptoSupport.deriveWrappingKey(password, salt);

            fileKey = CryptoSupport.decrypt(
                protectedKey,
                wrappingKey,
                context(fileId, "key")
            );

            if (fileKey.length != CryptoSupport.KEY_BYTES) {
                throw new IOException("Invalid recovered file key.");
            }

            plaintext = CryptoSupport.decrypt(
                encryptedContents,
                fileKey,
                context(fileId, "data")
            );

            // Nothing is written until both authentication tags pass.
            writePlaintext(output, plaintext);

        } finally {
            if (wrappingKey != null) {
                Arrays.fill(wrappingKey, (byte) 0);
            }

            if (fileKey != null) {
                Arrays.fill(fileKey, (byte) 0);
            }

            if (plaintext != null) {
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    private void writePlaintext(Path output, byte[] plaintext)
            throws IOException {

        Path absolute = output.toAbsolutePath().normalize();
        Path parent = absolute.getParent();

        if (parent == null) {
            throw new IllegalArgumentException("Invalid output path.");
        }

        Path realParent = parent.toRealPath();
        Path destination = realParent.resolve(absolute.getFileName());

        if (destination.startsWith(applicationDirectory)) {
            throw new IllegalArgumentException(
                "Output cannot be inside application storage."
            );
        }

        UserPrincipal owner = Files.getOwner(
            userDirectory, LinkOption.NOFOLLOW_LINKS
        );

        PosixFileAttributes parentAttributes = Files.readAttributes(
            realParent,
            PosixFileAttributes.class,
            LinkOption.NOFOLLOW_LINKS
        );

        // Write into a directory controlled by the current Linux user.
        if (!parentAttributes.isDirectory()
                || !parentAttributes.owner().equals(owner)
                || parentAttributes.permissions().contains(
                    PosixFilePermission.GROUP_WRITE)
                || parentAttributes.permissions().contains(
                    PosixFilePermission.OTHERS_WRITE)) {
            throw new IOException("Unsafe output directory.");
        }

        Path temporary = null;

        try {
            temporary = Files.createTempFile(
                realParent,
                ".sfm-decrypt-",
                ".tmp",
                PosixFilePermissions.asFileAttribute(FILE_PERMISSIONS)
            );

            Files.write(
                temporary,
                plaintext,
                StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING,
                LinkOption.NOFOLLOW_LINKS
            );

            // Fails if any entry already occupies the destination name.
            Files.createLink(destination, temporary);

        } finally {
            if (temporary != null) {
                try {
                    Files.deleteIfExists(temporary);
                } catch (IOException e) {
                    System.err.println(
                        "Warning: a temporary plaintext file "
                        + "could not be removed."
                    );
                }
            }
        }
    }
    private byte[] readSource(Path source) throws IOException {
        Path absolute = source.toAbsolutePath().normalize();
        Path parent = absolute.getParent();

        if (parent == null) {
            throw new IllegalArgumentException(
                "Source must be a regular file."
            );
        }

        // Resolve parent directories while retaining the final path component.
        Path resolved = parent.toRealPath().resolve(absolute.getFileName());

        if (resolved.startsWith(applicationDirectory)) {
            throw new IllegalArgumentException(
                "Source cannot be inside application storage."
            );
        }

        PosixFileAttributes attributes = Files.readAttributes(
            resolved,
            PosixFileAttributes.class,
            LinkOption.NOFOLLOW_LINKS
        );

        if (!attributes.isRegularFile()) {
            throw new IllegalArgumentException(
                "Source must be a regular file, not a symbolic link."
            );
        }

        if (attributes.size() > CryptoSupport.MAX_PLAINTEXT_BYTES) {
            throw new IllegalArgumentException(
                "Source exceeds the 16 MiB limit."
            );
        }

        byte[] contents;

        try (InputStream input = Files.newInputStream(
                resolved,
                StandardOpenOption.READ,
                LinkOption.NOFOLLOW_LINKS)) {

            // Enforce the limit during reading too, in case the file grows.
            contents = input.readNBytes(
                CryptoSupport.MAX_PLAINTEXT_BYTES + 1
            );
        }

        if (contents.length > CryptoSupport.MAX_PLAINTEXT_BYTES) {
            Arrays.fill(contents, (byte) 0);

            throw new IllegalArgumentException(
                "Source exceeds the 16 MiB limit."
            );
        }

        return contents;
    }

    private byte[] context(String fileId, String purpose) {
        return ("SFM-v1|" + username + "|" + fileId + "|" + purpose)
            .getBytes(StandardCharsets.UTF_8);
    }
}