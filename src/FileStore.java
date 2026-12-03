import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

public final class FileStore {
    private static final int FORMAT_MAGIC = 0x53464D31;
    private static final int FORMAT_OVERHEAD = 116;
    private static final String FILE_ID_PATTERN =
        "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

    private final Path applicationDirectory;
    private final Path userDirectory;
    private final String username;
    private final UserStore users;

    
    public FileStore(UserStore users, String username) throws IOException {
        if (username == null || !username.matches("[a-z][a-z0-9_]{2,31}")) {
            throw new IllegalArgumentException("Invalid username.");
        }
        this.username = username;
        this.users = users;
        applicationDirectory = SafeFileAccess.absolute(users.storageDirectory());
        userDirectory = applicationDirectory.resolve(username + ".files");
        try (SafeFileAccess.Directory directory =
                SafeFileAccess.openDirectory(applicationDirectory, true)) {
            directory.requireCurrentOwner();
            SafeFileAccess.createPrivateDirectory(userDirectory);
        }
    }

    public String encrypt(Path source, char[] password)
            throws IOException, GeneralSecurityException {
        byte[] plaintext = null;
        byte[] fileKey = null;
        byte[] wrappingKey = null;
        try {
            Path input = SafeFileAccess.external(source, applicationDirectory);
            try (SafeFileAccess.Directory parent =
                    SafeFileAccess.openDirectory(input.getParent(), false)) {
                plaintext = parent.readSingleLink(input.getFileName().toString(),
                    CryptoSupport.MAX_PLAINTEXT_BYTES, false);
            }
            String fileId = UUID.randomUUID().toString();
            byte[] salt = CryptoSupport.createSalt();
            fileKey = CryptoSupport.createFileKey();
            wrappingKey = CryptoSupport.deriveWrappingKey(password, salt);
            byte[] protectedKey = CryptoSupport.encrypt(
                fileKey, wrappingKey, context(fileId, "key"));
            wipe(wrappingKey);
            wrappingKey = null;
            byte[] encrypted = CryptoSupport.encrypt(
                plaintext, fileKey, context(fileId, "data"));
            int plaintextLength = plaintext.length;
            wipe(plaintext);
            plaintext = null;
            wipe(fileKey);
            fileKey = null;
            byte[] record = ByteBuffer.allocate(plaintextLength + FORMAT_OVERHEAD)
                .putInt(FORMAT_MAGIC).put(salt)
                .putInt(protectedKey.length).put(protectedKey)
                .putInt(encrypted.length).put(encrypted).array();
            try (SafeFileAccess.Directory directory =
                    SafeFileAccess.openDirectory(userDirectory, true)) {
                directory.writeNew(fileId + ".sfm", record);
            }
            return fileId;
        } finally {
            wipe(plaintext);
            wipe(fileKey);
            wipe(wrappingKey);
        }
    }

    public List<String> list() throws IOException {
        List<String> ids = new ArrayList<>();
        try (SafeFileAccess.Directory directory =
                SafeFileAccess.openDirectory(userDirectory, true)) {
            for (String name : directory.names()) {
                if (name.matches(FILE_ID_PATTERN + "\\.sfm")) {
                    directory.requireSingleLink(name, true);
                    ids.add(name.substring(0, name.length() - 4));
                }
            }
        }
        Collections.sort(ids);
        return ids;
    }

    public void decrypt(String fileId, Path output, char[] password)
            throws IOException, GeneralSecurityException {
        if (fileId == null || !fileId.matches(FILE_ID_PATTERN)) {
            throw new IllegalArgumentException("Invalid file ID.");
        }
        Path destination = SafeFileAccess.external(output, applicationDirectory);
        byte[] record;
        try (SafeFileAccess.Directory directory =
                SafeFileAccess.openDirectory(userDirectory, true)) {
            record = directory.readSingleLink(fileId + ".sfm",
                CryptoSupport.MAX_PLAINTEXT_BYTES + FORMAT_OVERHEAD, true);
        }
        if (record.length < FORMAT_OVERHEAD) {
            throw new IOException("Invalid stored file size.");
        }
        ByteBuffer input = ByteBuffer.wrap(record);
        if (input.getInt() != FORMAT_MAGIC) {
            throw new IOException("Unsupported stored format.");
        }
        byte[] salt = new byte[CryptoSupport.SALT_BYTES];
        input.get(salt);
        if (input.getInt() != 60) {
            throw new IOException("Invalid protected key size.");
        }
        byte[] protectedKey = new byte[60];
        input.get(protectedKey);
        int encryptedLength = input.getInt();
        if (encryptedLength < 28
                || encryptedLength > CryptoSupport.MAX_PLAINTEXT_BYTES + 28
                || encryptedLength != input.remaining()) {
            throw new IOException("Invalid encrypted content size.");
        }
        byte[] encrypted = new byte[encryptedLength];
        input.get(encrypted);
        byte[] wrappingKey = null;
        byte[] fileKey = null;
        byte[] plaintext = null;
        try {
            wrappingKey = CryptoSupport.deriveWrappingKey(password, salt);
            fileKey = CryptoSupport.decrypt(
                protectedKey, wrappingKey, context(fileId, "key"));
            wipe(wrappingKey);
            wrappingKey = null;
            if (fileKey.length != CryptoSupport.KEY_BYTES) {
                throw new IOException("Invalid recovered key.");
            }
            plaintext = CryptoSupport.decrypt(
                encrypted, fileKey, context(fileId, "data"));
            wipe(fileKey);
            fileKey = null;
            
            try (SafeFileAccess.Directory parent =
                    SafeFileAccess.openDirectory(destination.getParent(), false)) {
                parent.writeNew(destination.getFileName().toString(), plaintext);
            }
        } finally {
            wipe(wrappingKey);
            wipe(fileKey);
            wipe(plaintext);
        }
    }

    
    public void delete(String fileId, char[] password)
            throws IOException, GeneralSecurityException {
        if (fileId == null || !fileId.matches(FILE_ID_PATTERN)) {
            throw new IllegalArgumentException("Invalid file ID.");
        }
        if (!users.authenticate(username, password)) {
            throw new GeneralSecurityException("Authentication failed.");
        }
        try (SafeFileAccess.Directory directory =
                SafeFileAccess.openDirectory(userDirectory, true)) {
            directory.overwriteAndDelete(fileId + ".sfm",
                CryptoSupport.MAX_PLAINTEXT_BYTES + FORMAT_OVERHEAD);
        }
    }

    private byte[] context(String fileId, String purpose) {
        return ("SFM-v1|" + username + "|" + fileId + "|" + purpose)
            .getBytes(StandardCharsets.UTF_8);
    }

    private static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}