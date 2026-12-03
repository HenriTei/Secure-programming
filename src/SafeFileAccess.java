import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.util.*;

public final class SafeFileAccess {
    private static final Set<PosixFilePermission> PRIVATE_DIRECTORY =
        PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> PRIVATE_FILE =
        PosixFilePermissions.fromString("rw-------");

    private SafeFileAccess() { }

    public static Path absolute(Path path) {
        if (path == null || path.toString().isBlank()
                || path.toString().length() > 4096
                || path.toString().chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("Invalid path.");
        }
        Path absolute = path.toAbsolutePath();
        for (Path part : absolute) {
            if (part.toString().equals("..")) {
                throw new IllegalArgumentException("Parent traversal is not permitted.");
            }
        }
        return absolute.normalize();
    }

    public static Path external(Path path, Path storage) {
        Path absolute = absolute(path);
        if (absolute.getParent() == null || absolute.startsWith(absolute(storage))) {
            throw new IllegalArgumentException("Invalid external file location.");
        }
        return absolute;
    }

    public static void createPrivateDirectory(Path path) throws IOException {
        Path absolute = absolute(path);

        try (Directory parent = openDirectory(absolute.getParent(), false)) {
            parent.requireCurrentOwner();
            try {
                Files.createDirectory(absolute,
                    PosixFilePermissions.asFileAttribute(PRIVATE_DIRECTORY));
            } catch (FileAlreadyExistsException e) {
                
            }
            try (Directory existing = openDirectory(absolute, true)) {
                existing.requireCurrentOwner();
            }
        }
    }

    public static Directory openDirectory(Path path, boolean privateRequired)
            throws IOException {
        Path absolute = absolute(path);
        UserPrincipalLookupService lookup = absolute.getFileSystem()
            .getUserPrincipalLookupService();
        UserPrincipal user = lookup.lookupPrincipalByName(System.getProperty("user.name"));
        UserPrincipal root = lookup.lookupPrincipalByName("root");
        DirectoryStream<Path> initial = Files.newDirectoryStream(absolute.getRoot());
        if (!(initial instanceof SecureDirectoryStream<?>)) {
            initial.close();
            throw new IOException("Secure directory access is unavailable.");
        }
        @SuppressWarnings("unchecked")
        SecureDirectoryStream<Path> current = (SecureDirectoryStream<Path>) initial;
        try {
            checkDirectory(attributes(current), user, root, false);
            for (Path part : absolute) {
                SecureDirectoryStream<Path> next =
                    current.newDirectoryStream(part, LinkOption.NOFOLLOW_LINKS);
                SecureDirectoryStream<Path> previous = current;
                current = next;
                previous.close();
                checkDirectory(attributes(current), user, root, false);
            }
            checkDirectory(attributes(current), user, root, privateRequired);
            Directory result = new Directory(absolute, current, user);
            current = null; 
            return result;
        } finally {
            if (current != null) {
                current.close();
            }
        }
    }

    private static PosixFileAttributes attributes(SecureDirectoryStream<Path> dir)
            throws IOException {
        PosixFileAttributeView view = dir.getFileAttributeView(PosixFileAttributeView.class);
        if (view == null) {
            throw new IOException("POSIX attributes are unavailable.");
        }
        return view.readAttributes();
    }

    private static boolean writableByOthers(Set<PosixFilePermission> permissions) {
        return permissions.contains(PosixFilePermission.GROUP_WRITE)
            || permissions.contains(PosixFilePermission.OTHERS_WRITE);
    }

    private static void checkDirectory(PosixFileAttributes attrs,
            UserPrincipal user, UserPrincipal root, boolean privateRequired)
            throws IOException {
        if (!attrs.isDirectory()
                || (!attrs.owner().equals(user) && !attrs.owner().equals(root))
                || writableByOthers(attrs.permissions())
                || (privateRequired && (!attrs.owner().equals(user)
                    || !attrs.permissions().equals(PRIVATE_DIRECTORY)))) {
            throw new IOException("Unsafe directory.");
        }
    }

    public static final class Directory implements AutoCloseable {
        private final Path path;
        private final SecureDirectoryStream<Path> handle;
        private final UserPrincipal user;

        private Directory(Path path, SecureDirectoryStream<Path> handle,
                UserPrincipal user) {
            this.path = path;
            this.handle = handle;
            this.user = user;
        }

        public void requireCurrentOwner() throws IOException {
            if (!attributes(handle).owner().equals(user)) {
                throw new IOException("Directory is not owned by the current user.");
            }
        }

        private Path entry(String name) {
            Path result = path.getFileSystem().getPath(name);
            if (name.isBlank() || result.isAbsolute() || result.getNameCount() != 1
                    || name.equals(".") || name.equals("..")
                    || name.chars().anyMatch(Character::isISOControl)) {
                throw new IllegalArgumentException("Invalid entry name.");
            }
            return result;
        }

        public PosixFileAttributes regularFile(String name, boolean privateRequired)
                throws IOException {
            PosixFileAttributeView view = handle.getFileAttributeView(
                entry(name), PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (view == null) {
                throw new IOException("POSIX attributes are unavailable.");
            }
            PosixFileAttributes attrs = view.readAttributes();
            if (!attrs.isRegularFile() || !attrs.owner().equals(user)
                    || writableByOthers(attrs.permissions())
                    || (privateRequired && !attrs.permissions().equals(PRIVATE_FILE))) {
                throw new IOException("Unsafe file.");
            }
            return attrs;
        }

        public void requireSingleLink(String name, boolean privateRequired) throws IOException {
            PosixFileAttributes before = regularFile(name, privateRequired);
            Object directoryKey = attributes(handle).fileKey();
            Object pathKey = Files.readAttributes(path, PosixFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS).fileKey();
            if (directoryKey == null || !directoryKey.equals(pathKey)) {
                throw new IOException("Directory changed.");
            }
            Map<String, Object> unix = Files.readAttributes(path.resolve(entry(name)),
                "unix:nlink,fileKey", LinkOption.NOFOLLOW_LINKS);
            if (before.fileKey() == null || !before.fileKey().equals(unix.get("fileKey"))
                    || !(unix.get("nlink") instanceof Number links)
                    || links.longValue() != 1) {
                throw new IOException("Unsafe linked file.");
            }
        }

        public byte[] readSingleLink(String name, int limit, boolean privateRequired)
                throws IOException {
            requireSingleLink(name, privateRequired);
            byte[] result = read(name, limit, privateRequired);
            boolean complete = false;
            try {
                requireSingleLink(name, privateRequired);
                complete = true;
                return result;
            } finally {
                if (!complete) Arrays.fill(result, (byte) 0);
            }
        }

        public byte[] read(String name, int limit, boolean privateRequired)
                throws IOException {
            if (limit < 0 || limit > CryptoSupport.MAX_PLAINTEXT_BYTES + 116) {
                throw new IllegalArgumentException("Invalid read limit.");
            }
            if (regularFile(name, privateRequired).size() > limit) {
                throw new IOException("File exceeds the supported size.");
            }

            byte[] buffer = null;
            byte[] probe = new byte[1];
            boolean complete = false;
            try {
                try (SeekableByteChannel input = handle.newByteChannel(entry(name),
                        Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))) {
                    long size = input.size();
                    if (size < 0 || size > limit) {
                        throw new IOException("File exceeds the supported size.");
                    }
                    buffer = new byte[(int) size];
                    ByteBuffer bytes = ByteBuffer.wrap(buffer);
                    while (bytes.hasRemaining()) {
                        OperationLifecycle.check();
                        bytes.limit(Math.min(buffer.length, bytes.position() + 8192));
                        if (input.read(bytes) <= 0) {
                            throw new IOException("File changed or could not be read.");
                        }
                        bytes.limit(buffer.length);
                    }
                    OperationLifecycle.check();
                    if (input.read(ByteBuffer.wrap(probe)) != -1) {
                        throw new IOException("File changed while being read.");
                    }
                }
                complete = true;
                return buffer;
            } finally {
                Arrays.fill(probe, (byte) 0);
                if (!complete && buffer != null) Arrays.fill(buffer, (byte) 0);
            }
        }

        public List<String> names() throws IOException {
            List<String> names = new ArrayList<>();
            try {
                for (Path item : handle) {
                    if (names.size() == 10_000) {
                        throw new IOException("Too many storage entries.");
                    }
                    names.add(item.getFileName().toString());
                }
            } catch (DirectoryIteratorException e) {
                throw e.getCause();
            }
            return names;
        }

        public void overwriteAndDelete(String name, int limit) throws IOException {
            try (OperationLifecycle.Guard guard = OperationLifecycle.mutation()) {
            guard.check();
            requireCurrentOwner();
            Path relative = entry(name);
            PosixFileAttributes before = regularFile(name, true);
            if (limit < 0 || before.size() > limit) {
                throw new IOException("Invalid deletion size.");
            }

            Object directoryKey = attributes(handle).fileKey();
            Object pathKey = Files.readAttributes(path, PosixFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS).fileKey();
            if (directoryKey == null || !directoryKey.equals(pathKey)) {
                throw new IOException("Directory changed.");
            }
            Map<String, Object> unix = Files.readAttributes(path.resolve(relative),
                "unix:nlink,fileKey", LinkOption.NOFOLLOW_LINKS);
            if (before.fileKey() == null || !before.fileKey().equals(unix.get("fileKey"))
                    || !(unix.get("nlink") instanceof Number links)
                    || links.longValue() != 1) {
                throw new IOException("Unsafe linked file.");
            }
            try (SeekableByteChannel channel = handle.newByteChannel(relative,
                    Set.of(StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS))) {
                if (!(channel instanceof FileChannel file)) {
                    throw new IOException("Durable overwrite is unavailable.");
                }
                long size = channel.size();
                if (size != before.size()) {
                    throw new IOException("File changed.");
                }
                ByteBuffer zeros = ByteBuffer.allocate(8192);
                long remaining = size;
                while (remaining > 0) {
                    OperationLifecycle.check();
                    zeros.clear();
                    zeros.limit((int) Math.min(zeros.capacity(), remaining));
                    while (zeros.hasRemaining()) {
                        int written = channel.write(zeros);
                        if (written <= 0) {
                            throw new IOException("Overwrite made no progress.");
                        }
                        remaining -= written;
                    }
                }
                file.force(true);
            }
            PosixFileAttributes after = regularFile(name, true);
            if (!before.fileKey().equals(after.fileKey())) {
                throw new IOException("File changed.");
            }
            OperationLifecycle.check();
            handle.deleteFile(relative);
            }
        }

        public void appendAudit(String name, byte[] record) throws IOException {
            requireCurrentOwner();
            if (record.length == 0 || record.length > 1024) {
                throw new IOException("Invalid log record size.");
            }
            Path relative = entry(name);
            try (SeekableByteChannel created = handle.newByteChannel(relative,
                    Set.of(StandardOpenOption.WRITE, StandardOpenOption.CREATE_NEW,
                        LinkOption.NOFOLLOW_LINKS),
                    PosixFilePermissions.asFileAttribute(PRIVATE_FILE))) {
                
                if (!created.isOpen()) throw new IOException("Log creation failed.");
            } catch (FileAlreadyExistsException e) {
                
            }
            PosixFileAttributes before = regularFile(name, true);
            Object directoryKey = attributes(handle).fileKey();
            Object pathKey = Files.readAttributes(path, PosixFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS).fileKey();
            if (directoryKey == null || !directoryKey.equals(pathKey)) {
                throw new IOException("Log directory changed.");
            }
            Map<String, Object> unix = Files.readAttributes(path.resolve(relative),
                "unix:nlink,fileKey", LinkOption.NOFOLLOW_LINKS);
            if (before.fileKey() == null || !before.fileKey().equals(unix.get("fileKey"))
                    || !(unix.get("nlink") instanceof Number links)
                    || links.longValue() != 1) {
                throw new IOException("Unsafe log link.");
            }
            try (SeekableByteChannel channel = handle.newByteChannel(relative,
                    Set.of(StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS))) {
                if (!(channel instanceof FileChannel file)) {
                    throw new IOException("Log locking unavailable.");
                }
                try (var lock = file.lock()) {
                    if (!lock.isValid()) throw new IOException("Log lock failed.");
                    long size = file.size();
                    if (size > 1024 * 1024 - record.length) {
                        throw new IOException("Log capacity reached.");
                    }
                    file.position(size);
                    ByteBuffer buffer = ByteBuffer.wrap(record);
                    while (buffer.hasRemaining()) {
                        if (file.write(buffer) <= 0) throw new IOException("Log write stalled.");
                    }
                    file.force(true);
                }
            }
        }

        public void writeNew(String name, byte[] bytes) throws IOException {
            try (OperationLifecycle.Guard guard = OperationLifecycle.mutation()) {
            guard.check();
            requireCurrentOwner();
            Path destination = entry(name);
            Path temporary = entry(".sfm-write-" + UUID.randomUUID() + ".tmp");
            boolean created = false;
            try {
                try (SeekableByteChannel output = handle.newByteChannel(temporary,
                        Set.of(StandardOpenOption.WRITE, StandardOpenOption.CREATE_NEW,
                            LinkOption.NOFOLLOW_LINKS),
                        PosixFilePermissions.asFileAttribute(PRIVATE_FILE))) {
                    created = true;
                    ByteBuffer buffer = ByteBuffer.wrap(bytes);
                    while (buffer.hasRemaining()) {
                        OperationLifecycle.check();
                        int end = Math.min(bytes.length, buffer.position() + 8192);
                        buffer.limit(end);
                        if (output.write(buffer) <= 0) throw new IOException("Write stalled.");
                        buffer.limit(bytes.length);
                    }
                    if (output instanceof FileChannel file) {
                        file.force(true);
                    }
                }

                PosixFileAttributes byPath = Files.readAttributes(path,
                    PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                Object openedKey = attributes(handle).fileKey();
                if (openedKey == null || !openedKey.equals(byPath.fileKey())) {
                    throw new IOException("Output directory changed.");
                }
                OperationLifecycle.check();
                Files.createLink(path.resolve(destination), path.resolve(temporary));
            } finally {
                if (created) {
                    try {
                        handle.deleteFile(temporary);
                    } catch (IOException e) {
                        System.err.println("Warning: temporary file cleanup failed; "
                            + "a private temporary file may remain.");
                    }
                }
            }
            }
        }

        @Override
        public void close() throws IOException {
            handle.close();
        }
    }
}