import argparse
import base64
import hashlib
import json
import pathlib
import pexpect
import secrets
import shutil
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument('--classes', type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2] / 'out/tests')
args = parser.parse_args()
base = pathlib.Path(tempfile.mkdtemp(prefix='.sfm-policy-cli-', dir=pathlib.Path.home()))
base.chmod(0o700)
passed = 0
children = []

def check(name, condition):
    global passed
    if not condition:
        raise AssertionError(name)
    passed += 1
    print('PASS:', name, flush=True)

def run(arguments, answers=()):
    child = pexpect.spawn('java', ['-Duser.home=' + str(base), '-cp', str(args.classes.resolve()), 'Main', *arguments], encoding='utf-8', timeout=30)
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
    short = 'LegacyPass1!'
    blocked = '123456789123456789'
    strong = 'silver clouds above a quiet lake'
    rc, output = run(['register', 'shortuser'], [short])
    check('CLI rejects short registration before confirmation', rc == 1 and '15 characters' in output)
    root = base / '.secure-file-manager'
    check('short registration leaves no account', not (root / 'shortuser.account').exists())
    rc, output = run(['register', 'weakuser'], [blocked, blocked])
    check('CLI rejects blocklisted registration', rc == 1 and not (root / 'weakuser.account').exists())
    check('blocklist rejection logged as failure', events()[-1]['event'] == 'REGISTER' and events()[-1]['outcome'] == 'FAILURE')
    check('rejected password is not echoed in error', blocked not in output and 'Exception' not in output)
    rc, output = run(['register', 'mismatch'], [strong, 'different clouds above a quiet lake'])
    check('CLI rejects mismatching confirmation', rc == 1 and not (root / 'mismatch.account').exists())
    rc, output = run(['register', 'alice'], [strong, strong])
    check('CLI accepts passphrase with spaces', rc == 0)
    rc, output = run(['list', 'alice'], [strong])
    check('CLI authenticates new passphrase', rc == 0)
    for username, password in [('legacy', short), ('oldblocked', blocked)]:
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000)
        record = ('version=1\nalgorithm=PBKDF2WithHmacSHA256\niterations=600000\nsalt='
            + base64.b64encode(salt).decode() + '\nhash=' + base64.b64encode(digest).decode() + '\n')
        account = root / (username + '.account')
        account.write_text(record)
        account.chmod(0o600)
        rc, output = run(['list', username], [password])
        check('CLI preserves existing password access for ' + username, rc == 0)
    account = root / 'alice.account'
    account.chmod(0o644)
    try:
        rc, output = run(['list', 'alice'], [strong])
        check('CLI rejects readable-by-others account', rc == 1 and 'Exception' not in output)
        check('unsafe account authentication recorded as failure', events()[-2]['event'] == 'AUTHENTICATION' and events()[-2]['outcome'] == 'FAILURE')
    finally:
        account.chmod(0o600)
    rc, output = run(['list', 'alice'], [strong])
    check('CLI resumes after account permissions restored', rc == 0)
    log = (root / 'audit.jsonl').read_text()
    check('policy and permission failures log no passwords', all(p not in log for p in (short, blocked, strong)))
    print('Passed', passed, 'policy CLI checks.')
finally:
    for child in children:
        if child.isalive():
            child.close(force=True)
    shutil.rmtree(base)