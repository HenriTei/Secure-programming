set -eu
cd "$(dirname "$0")"
umask 077
python3 -c 'import pexpect' 2>/dev/null || {
    echo 'Memory CLI tests require Python 3 and pexpect (Ubuntu package python3-pexpect).' >&2
    exit 1
}
mkdir -p out/tests
javac -Xlint:all -d out/tests src/*.java src/tests/*.java
java -Xmx32m -cp out/tests MemoryTest
python3 src/tests/check_memory_cli.py