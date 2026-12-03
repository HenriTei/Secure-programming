set -eu
cd "$(dirname "$0")"
umask 077
python3 -c 'import pexpect' 2>/dev/null || {
    echo 'Interruption tests require Python 3 and pexpect (Ubuntu package python3-pexpect).' >&2
    exit 1
}
mkdir -p out/tests
javac -Xlint:all -d out/tests src/*.java src/tests/*.java
python3 src/tests/check_interruption_cli.py