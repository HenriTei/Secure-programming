import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;

public final class AuditLog {
    public enum Event { REGISTER, AUTHENTICATION, ENCRYPT, DECRYPT, LIST, DELETE, INVALID_COMMAND }
    public enum Outcome { STARTED, SUCCESS, FAILURE, INTERRUPTED }
    private final Path directory;
    private final String session = UUID.randomUUID().toString();

    public AuditLog(UserStore users) {
        directory = users.storageDirectory();
    }

    public static Event command(String command) {
        return switch (command) {
            case "register" -> Event.REGISTER;
            case "encrypt" -> Event.ENCRYPT;
            case "decrypt" -> Event.DECRYPT;
            case "list" -> Event.LIST;
            case "delete" -> Event.DELETE;
            default -> Event.INVALID_COMMAND;
        };
    }

    public void record(Event event, Outcome outcome) throws IOException {
        if (event == null || outcome == null) throw new IllegalArgumentException();
        String json = "{\"timestamp\":\"" + Instant.now()
            + "\",\"session_id\":\"" + session
            + "\",\"source_address\":\"local\",\"event\":\"" + event.name()
            + "\",\"outcome\":\"" + outcome.name() + "\"}\n";
        try (SafeFileAccess.Directory parent = SafeFileAccess.openDirectory(directory, true)) {
            parent.appendAudit("audit.jsonl", json.getBytes(StandardCharsets.UTF_8));
        }
    }
}