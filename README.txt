# Secure File Encryption and Management System

A Java command-line application for password-authenticated encryption, listing, decryption and deletion of locally stored files. The application uses standard JCA/JCE cryptography and Linux/POSIX file permissions. No third-party Java library is required.

## Requirements and build

Use Linux with a filesystem supporting POSIX permissions, secure directory streams and hard links. Run as your ordinary OS account, not with sudo. Java 21 is the tested runtime/compiler version. Install a full JDK so that both java and javac are available. Python 3 and pexpect are needed for interactive CLI tests, not for normal application use.

On an Ubuntu installation whose repositories provide these packages:

    sudo apt install openjdk-21-jdk python3-pexpect

From the project directory:

    java -version
    javac -version
    mkdir -p out
    javac -Xlint:all -d out src/*.java
    java -cp out Main --help

Compile all Java source files together. Compiling only src/Main.java is insufficient for this project layout. Files under out are generated build output and should not be committed.

The 16 MiB maximum file-size cases were tested successfully with a 128 MiB Java heap. To set that heap limit explicitly:

    java -Xmx128m -cp out Main --help

This is a tested configuration, not a measured minimum memory requirement or a bound on total process memory. JVM native memory uses additional space. The application is not a streaming implementation.

## Commands

    java -cp out Main register USERNAME
    java -cp out Main encrypt USERNAME SOURCE
    java -cp out Main list USERNAME
    java -cp out Main decrypt USERNAME FILE_ID OUTPUT
    java -cp out Main delete USERNAME FILE_ID

Replace uppercase placeholders with your own values. Passwords are entered at the terminal prompt and are not displayed. Do not put passwords in command arguments. Use a real terminal; redirected or piped password input is not supported. Quote paths containing spaces.

Usernames contain 3–32 lowercase letters, digits or underscores and start with a letter. New passwords require at least 15 Unicode code points and at most 128 UTF-16 code units (15–128 characters for ordinary ASCII). Spaces are accepted. There is no uppercase/digit/symbol composition rule. New passwords matching the offline blocklist or the entire username are rejected. Existing passwords within the earlier supported 10–128-unit bounds remain usable; registration rules do not lock out old accounts.

Example workflow, using an existing private file you choose:

    java -cp out Main register demo_user
    java -cp out Main encrypt demo_user "/home/YOUR_LINUX_USER/Documents/input.txt"
    java -cp out Main list demo_user
    java -cp out Main decrypt demo_user FILE_ID "/home/YOUR_LINUX_USER/Documents/restored.txt"

Use the exact file ID printed by encrypt or list. The output path must not already exist. Encryption retains the original input. Decryption creates a separate plaintext file with mode 0600. The maximum source size is 16 MiB (16,777,216 bytes). Parent directories must exist, be owned by the current OS user or root, and not be group/world writable; the destination parent must be owned by the current user. Paths containing '..', symbolic links, or application-storage paths are rejected. Files with multiple hard links are rejected. An ordinary owner-controlled 0644 source is allowed, but a group/world-writable source is not. The program does not change original source permissions.

## Accounts and storage

Data is stored beneath the OS user's home directory:

    ~/.secure-file-manager/USERNAME.account
    ~/.secure-file-manager/USERNAME.files/FILE_ID.sfm
    ~/.secure-file-manager/audit.jsonl

Private directories require 0700. Account records, ciphertext records, audit logs and newly decrypted outputs require 0600. The program rejects unsafe ownership, permissions and relevant link types rather than silently changing them. Do not broaden storage permissions to make an error disappear.

Account records contain algorithm/iteration metadata, a random salt and a PBKDF2-HMAC-SHA256 password verifier. They do not contain plaintext passwords. There is no password-display, password-reset or password-change command. A forgotten password cannot be recovered by this program, and the original password is needed to unwrap stored file keys. Editing the verifier is not a way to recover existing ciphertext.

Different application usernames under the same Linux account share that OS identity. The OS owner and root can read or edit storage directly. Application authentication prevents unauthorized use through the CLI; it is not an isolation boundary against a hostile process with the same OS identity. The system assumes a trusted OS, runtime, application code and current OS account. A separate service identity would be needed for stronger owner isolation.

## Encryption and deletion

Content uses AES-256-GCM with a random per-file 32-byte key, random 12-byte nonce and 128-bit tag. The file key is wrapped using a password-derived key with a fresh salt and PBKDF2-HMAC-SHA256 at 600,000 iterations. Associated data binds the username, file ID and key/data purpose. Plaintext is not published until authentication tags are verified. No custom cryptographic primitive is implemented, and no FIPS certification is claimed.

The deletion command overwrites and removes the managed encrypted file only:

    java -cp out Main delete USERNAME FILE_ID

Deletion does not remove original input files or earlier decrypted outputs. It is irreversible once overwrite begins. An interrupted or failed deletion may leave a partially overwritten ciphertext file. The overwrite is best-effort; SSD wear levelling, snapshots, backups, journalling and copy-on-write storage prevent a guarantee of physical erasure.

## Interruption, memory and errors

Ctrl+C and SIGTERM request cancellation, give active mutations a bounded cleanup wait, clear tracked password arrays and attempt an INTERRUPTED audit event. Ctrl+Z suspends the process and does not clear its memory. SIGKILL, power loss, JVM crashes, blocked I/O and cleanup failures can leave private temporary files. After an interrupted operation, inspect the result before retrying; completed effects are not always rolled back.

Application-owned passwords, plaintext buffers, key arrays and account-record buffers are cleared when no longer needed or on handled failure paths. This reduces exposure but cannot guarantee erasure of JVM, garbage-collector, console or cryptographic-provider copies. Partial input still held inside Console.readPassword is outside the password-array registry.

Tested Java heap-allocation failures produce a generic message and exit with status 3. This is terminal handling, not a general recovery mechanism for arbitrary VM failure. Encryption/decryption remain whole-file operations with a 16 MiB input bound.

Typical exit statuses:

- 0: command completed normally.
- 1: validation, authentication, file or other ordinary operation failure.
- 2: final audit write failed; inspect the message because the command may already have completed.
- 3: handled heap exhaustion; inspect the operation's state before retrying.
- 130 or 143: observed Ctrl+C or SIGTERM termination on the tested Linux setup.

## Audit log

The JSON-lines log records timestamp, random session ID, source_address='local', fixed event and outcome. It intentionally excludes passwords, keys, plaintext, raw commands, usernames, source paths and file IDs. Events include registration, authentication, encryption, decryption, listing, deletion and invalid commands. Help remains available without logging.

The log is capped at 1 MiB. If the initial audit record cannot be written, the command is blocked. If the final audit write fails, the CLI warns that the operation may already have completed. Log appends use cross-process locking, but the file operation and log record are not one atomic transaction. Crashes can leave unmatched STARTED events or incomplete records. Logs are not tamper-proof against the OS owner.

No automatic log rotation is implemented. When necessary, stop all application instances and archive the complete log inside the private directory under a unique unused filename, preserving its 0600 mode. Do not truncate history or rotate while a command is running. The next non-help command creates a new log. Retain the archive according to your intended retention policy.

## Tests

Run from the project directory:

    sh test.sh
    sh test-interruption.sh
    sh test-memory.sh
    sh test-policy-permissions.sh

Expected counts:

- test.sh: 36 file-handling + 20 deletion + 13 logging checks.
- test-interruption.sh: 33 interruption checks.
- test-memory.sh: 20 memory + 14 memory CLI checks.
- test-policy-permissions.sh: 45 policy/permission + 14 policy CLI checks.

These scripts run 195 assertions in custom standalone Java/Python suites; they are not JUnit tests. They use disposable private storage and do not test against your real accounts. The Python suites require Linux signal and filesystem-notification behavior and approximately tens of MiB of disposable file storage.

If the optional audit-tests directory and test-final-audit.sh from the final audit package have been added, also run:

    sh test-final-audit.sh

That adds 36 boundary, 16 CLI logging and 17 CLI authentication/concurrency assertions. Counts do not measure branch coverage or prove the absence of vulnerabilities. Forced-crash recovery, physical disk erasure, all possible I/O failures and a hostile same-OS-user process are not guaranteed by these tests.

## Documentation and attribution

Docs/Deliverables.pdf is the original Checkpoint 1 plan. It uses future tense and should be retained as historical design material rather than presented as the final implementation report. Checkpoint 3 requires a draft report with Introduction, Implementation, Security Analysis and Conclusion, following the course's TalTech formatting instructions.

PasswordBlocklist.java contains data derived from the SecLists NCSC common-password list. Retain LICENSE-SecLists.txt with the project. Its pinned source is:

https://github.com/danielmiessler/SecLists/blob/7714b779e1509dbf686b3f196d6f591bc98646bc/Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt

The source snapshot contains 99,840 entries. The 331 entries that can satisfy the new length bounds are represented by SHA-256 digests for local matching; other entries fail length validation. This is a fixed historical blocklist, not a live check against every breach. SHA-256 is used only for blocklist membership; account verifiers still use salted PBKDF2.