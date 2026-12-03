import java.io.IOException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

public final class OperationLifecycle {
    private static final ReentrantLock MUTATION = new ReentrantLock();
    private static volatile boolean stopping;
    private static volatile boolean finished;
    private static volatile AuditLog audit;
    private static volatile AuditLog.Event event;
    private OperationLifecycle() { }

    public static void install() {
        Runtime.getRuntime().addShutdownHook(new Thread(OperationLifecycle::shutdown,
            "sfm-shutdown"));
    }

    public static void audit(AuditLog value, AuditLog.Event command) {
        event = command;
        audit = value;
    }

    public static void check() throws IOException {
        if (stopping) throw new IOException("Operation interrupted.");
    }

    public static Guard mutation() throws IOException {
        MUTATION.lock();
        try {
            check();
            return new Guard();
        } catch (IOException e) {
            MUTATION.unlock();
            throw e;
        }
    }

    public static boolean stopping() { return stopping; }
    public static void finished() { finished = true; }

    public static final class Guard implements AutoCloseable {
        private Guard() { }
        public void check() throws IOException { OperationLifecycle.check(); }
        @Override public void close() { MUTATION.unlock(); }
    }

    private static void shutdown() {
        if (finished) return;
        stopping = true;
        SecretMemory.clearAll(); 
        boolean acquired = false;
        try {
            acquired = MUTATION.tryLock(5, TimeUnit.SECONDS);
            if (!acquired) {
                System.err.println("Warning: shutdown cleanup timed out; private temporary files may remain.");
            } else {
                System.err.println("Operation interrupted. Check the result before retrying; "
                    + "deletion may have partially overwritten a stored file.");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            if (acquired) MUTATION.unlock();
        }
        
        AuditLog logger = audit;
        AuditLog.Event command = event;
        if (logger != null && command != null) {
            Thread writer = new Thread(() -> {
                try { logger.record(command, AuditLog.Outcome.INTERRUPTED); }
                catch (IOException | RuntimeException e) {
                    System.err.println("Warning: interruption audit record could not be saved.");
                }
            }, "sfm-interruption-audit");
            writer.setDaemon(true);
            writer.start();
            try {
                writer.join(2000);
                if (writer.isAlive()) System.err.println("Warning: interruption audit timed out.");
            } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
        }
    }
}