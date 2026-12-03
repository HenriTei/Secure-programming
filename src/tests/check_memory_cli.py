import argparse
import hashlib
import json
import pathlib
import pexpect
import shutil
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument('--classes', type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2] / 'out/tests')
args = parser.parse_args()
base = pathlib.Path(tempfile.mkdtemp(prefix='.sfm-memory-cli-', dir=pathlib.Path.home()))
base.chmod(0o700)
password = 'MemoryCliPassword123!'
children = []
passed = 0

def check(name, condition):
    global passed
    if not condition:
        raise AssertionError(name)
    passed += 1
    print('PASS:', name, flush=True)

def run(arguments, answers=(), heap='128m'):
    child = pexpect.spawn('java', ['-Xmx' + heap, '-Duser.home=' + str(base), '-cp', str(args.classes.resolve()), 'Main', *arguments], encoding='utf-8', timeout=60)
    child.setecho(False)
    children.append(child)
    for answer in answers:
        child.expect('(?i)password: ')
        child.sendline(answer)
    child.expect(pexpect.EOF)
    output = child.before
    child.close()
    return child.exitstatus, output

def events():
    return [json.loads(line) for line in (base / '.secure-file-manager/audit.jsonl').read_text().splitlines()]

try:
    rc, output = run(['register', 'alice'], [password, password], '32m')
    check('account registration with restricted heap', rc == 0)
    source = base / 'source'
    with source.open('wb') as stream:
        for _ in range(2048):
            stream.write(b'M' * 8192)
    source.chmod(0o600)
    original = hashlib.sha256(source.read_bytes()).digest()
    rc, output = run(['encrypt', 'alice', str(source)], [password], '32m')
    check('low-memory encryption exits with controlled status', rc == 3 and 'insufficient memory' in output)
    check('low-memory encryption hides stack trace', 'OutOfMemoryError' not in output and '\tat ' not in output)
    vault = base / '.secure-file-manager/alice.files'
    check('low-memory encryption publishes no stored file or temporary file', not list(vault.iterdir()))
    check('low-memory encryption audit closes as interrupted', events()[-1]['outcome'] == 'INTERRUPTED')
    rc, output = run(['encrypt', 'alice', str(source)], [password])
    check('maximum-size encryption with supported test heap', rc == 0)
    file_id = output.split('File ID: ')[1].strip()
    stored = vault / (file_id + '.sfm')
    stored_digest = hashlib.sha256(stored.read_bytes()).digest()
    destination = base / 'output'
    destination.mkdir(mode=0o700)
    rc, output = run(['decrypt', 'alice', file_id, str(destination / 'restored')], [password], '32m')
    check('low-memory decryption exits with controlled status', rc == 3 and 'insufficient memory' in output)
    check('low-memory decryption hides stack trace', 'OutOfMemoryError' not in output and '\tat ' not in output)
    check('low-memory decryption leaves no plaintext output or temporary file', not list(destination.iterdir()))
    check('low-memory decryption preserves ciphertext', hashlib.sha256(stored.read_bytes()).digest() == stored_digest)
    check('low-memory decryption audit closes as interrupted', events()[-1]['outcome'] == 'INTERRUPTED')
    rc, output = run(['decrypt', 'alice', file_id, str(destination / 'restored')], [password])
    check('maximum-size decryption still succeeds', rc == 0 and hashlib.sha256((destination / 'restored').read_bytes()).digest() == original)
    check('memory failures preserve original plaintext', hashlib.sha256(source.read_bytes()).digest() == original)
    check('password absent from audit log', password not in (base / '.secure-file-manager/audit.jsonl').read_text())
    print('Passed', passed, 'memory CLI checks.')
finally:
    for child in children:
        if child.isalive():
            child.close(force=True)
    shutil.rmtree(base)