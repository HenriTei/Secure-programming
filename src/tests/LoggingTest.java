import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;

public final class LoggingTest {
    private static int passed;
    @FunctionalInterface private interface Action { void run() throws Exception; }
    private static void check(String name, boolean ok) {
        if (!ok) throw new AssertionError(name);
        System.out.println("PASS: " + name);
        passed++;
    }
    private static void rejected(String name, Action action) throws Exception {
        try { action.run(); }
        catch (IOException e) { check(name, true); return; }
        throw new AssertionError("Unexpectedly accepted: " + name);
    }
    public static void main(String[] args) throws Exception {
        String home = System.getProperty("user.home");
        Path base = Files.createTempDirectory(Path.of(home), ".sfm-log-tests-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        System.setProperty("user.home", base.toString());
        try {
            UserStore users = new UserStore();
            AuditLog audit = new AuditLog(users);
            Path log = users.storageDirectory().resolve("audit.jsonl");
            audit.record(AuditLog.Event.ENCRYPT, AuditLog.Outcome.STARTED);
            String first = Files.readString(log);
            audit.record(AuditLog.Event.ENCRYPT, AuditLog.Outcome.SUCCESS);
            check("audit appends without replacing history", Files.readString(log).startsWith(first)
                && Files.readAllLines(log).size() == 2);
            check("audit mode 0600", Files.getPosixFilePermissions(log).equals(
                PosixFilePermissions.fromString("rw-------")));
            check("local source recorded", first.contains("\"source_address\":\"local\""));
            check("invalid command maps to fixed event",
                AuditLog.command("secret\nforged") == AuditLog.Event.INVALID_COMMAND);
            audit.record(AuditLog.command("secret\nforged"), AuditLog.Outcome.FAILURE);
            check("raw command never logged", !Files.readString(log).contains("secret")
                && !Files.readString(log).contains("forged"));
            Path target = base.resolve("target");
            Files.writeString(target, "UNCHANGED");
            Files.delete(log);
            Files.createSymbolicLink(log, target);
            rejected("audit symlink rejected", () -> audit.record(AuditLog.Event.LIST, AuditLog.Outcome.STARTED));
            check("audit symlink target preserved", Files.readString(target).equals("UNCHANGED"));
            Files.delete(log);
            Files.createLink(log, target);
            Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("rw-------"));
            rejected("audit hard link rejected", () -> audit.record(AuditLog.Event.LIST, AuditLog.Outcome.STARTED));
            check("audit hard-link target preserved", Files.readString(target).equals("UNCHANGED"));
            Files.delete(log);
            Files.createDirectory(log);
            rejected("audit directory rejected", () -> audit.record(AuditLog.Event.LIST, AuditLog.Outcome.STARTED));
            Files.delete(log);
            audit.record(AuditLog.Event.LIST, AuditLog.Outcome.STARTED);
            Files.setPosixFilePermissions(log, PosixFilePermissions.fromString("rw-r--r--"));
            rejected("audit unsafe permissions rejected", () -> audit.record(AuditLog.Event.LIST, AuditLog.Outcome.SUCCESS));
            Files.setPosixFilePermissions(log, PosixFilePermissions.fromString("rw-------"));
            byte[] full = new byte[1024 * 1024];
            Files.write(log, full);
            rejected("audit size limit enforced", () -> audit.record(AuditLog.Event.LIST, AuditLog.Outcome.STARTED));
            check("full audit log not truncated", Files.size(log) == full.length);
            System.out.println("Passed " + passed + " logging checks.");
        } finally {
            System.setProperty("user.home", home);
            try (var paths = Files.walk(base)) {
                for (Path p : paths.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
            }
        }
    }
}
