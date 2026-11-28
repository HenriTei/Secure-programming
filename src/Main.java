public class Main {
    public static void main(String[] args) {
        if (args.length != 1 || !args[0].equals("help")) {
            System.err.println("Usage: java -cp out Main help");
            System.exit(1);
        }

        System.out.println("Secure File Encryption and Management System");
        System.out.println();
        System.out.println("Commands:");
        System.out.println("  help    Display this help message");
        System.out.println();
        System.out.println("Encryption and decryption are not implemented yet.");
    }
}
