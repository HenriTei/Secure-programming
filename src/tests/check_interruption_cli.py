import argparse, ctypes, json, os, pathlib, pexpect, select, shutil, signal, tempfile, time
parser = argparse.ArgumentParser()
parser.add_argument('--classes', type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2]/'out/tests')
args = parser.parse_args()
base = pathlib.Path(tempfile.mkdtemp(prefix='.sfm-interruption-', dir=pathlib.Path.home()))
base.chmod(0o700)
pw = 'InterruptionPassword123!'
children = []
passed = 0

def check(name, condition):
    global passed
    if not condition: raise AssertionError(name)
    passed += 1
    print('PASS:', name, flush=True)

def spawn(arguments):
    c = pexpect.spawn('java', ['-Duser.home='+str(base), '-cp', str(args.classes.resolve()), 'Main', *arguments], encoding='utf-8', timeout=20)
    c.setecho(False)
    children.append(c)
    return c

def finish(c):
    c.expect(pexpect.EOF)
    text = c.before
    c.close()
    return c.exitstatus, text

def run(arguments, answers=()):
    c = spawn(arguments)
    for answer in answers:
        c.expect('(?i)password: ')
        c.sendline(answer)
    return finish(c)

def records():
    return [json.loads(line) for line in (base/'.secure-file-manager/audit.jsonl').read_text().splitlines()]

def interrupted(c, kind):
    if kind == 'Ctrl+C': c.sendcontrol('c')
    else: os.kill(c.pid, signal.SIGTERM)
    return finish(c)

def watch(directory, mask):
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_CLOEXEC)
    if fd < 0: raise OSError(ctypes.get_errno(), 'inotify_init1')
    if libc.inotify_add_watch(fd, os.fsencode(directory), mask) < 0:
        os.close(fd)
        raise OSError(ctypes.get_errno(), 'inotify_add_watch')
    return fd

try:
    rc, _ = run(['register', 'alice'], [pw, pw])
    check('disposable account setup', rc == 0)
    for kind in ['Ctrl+C', 'SIGTERM']:
        for command, username, confirmation in [('register', 'newuser', False), ('register', 'newuser', True), ('list', 'alice', False)]:
            before = len(records())
            c = spawn([command, username])
            c.expect('(?i)password: ')
            if confirmation:
                c.sendline(pw)
                c.expect('(?i)password: ')
            rc, text = interrupted(c, kind)
            label = kind+' '+command+(' confirmation' if confirmation else ' password')
            check(label+' exits promptly', rc in (130,143) and 'Exception' not in text)
            events = records()[before:]
            check(label+' logged as interrupted', events[-1]['outcome']=='INTERRUPTED' and events[-1]['event']==command.upper())
            check(label+' leaves no registration residue', not (base/'.secure-file-manager/newuser.account').exists() and not list((base/'.secure-file-manager').glob('.sfm-write-*')))
    for confirmation in [False, True]:
        c = spawn(['register', 'eofuser'])
        c.expect('(?i)password: ')
        if confirmation:
            c.sendline(pw); c.expect('(?i)password: ')
        c.sendcontrol('d')
        rc, text = finish(c)
        check('EOF '+str(confirmation)+' handled', rc==1 and 'Exception' not in text and records()[-1]['outcome']=='FAILURE')
    source = base/'input'
    source.write_bytes(b'P'*(16*1024*1024)); source.chmod(0o600)
    rc, text = run(['encrypt', 'alice', str(source)], [pw])
    check('encrypted fixture setup', rc==0)
    fid = text.split('File ID: ')[1].strip()
    for kind in ['Ctrl+C', 'SIGTERM']:
        directory = base/('output-'+kind.replace('+',''))
        directory.mkdir(mode=0o700)
        fd = watch(directory, 0x100)            
        try:
            c = spawn(['decrypt','alice',fid,str(directory/'plaintext')])
            c.expect('(?i)password: ');c.sendline(pw)
            if not select.select([fd],[],[],20)[0]: raise AssertionError('No temporary output event')
            os.read(fd,65536)
            os.kill(c.pid,signal.SIGSTOP)
            time.sleep(0.05)
                                                                                           
            check(kind+' intercepted temporary output before publication', bool(list(directory.glob('.sfm-write-*'))) and not (directory/'plaintext').exists())
            if kind=='Ctrl+C':c.sendcontrol('c')
            else:os.kill(c.pid,signal.SIGTERM)
            os.kill(c.pid,signal.SIGCONT)
            rc,text=finish(c)
            check(kind+' output cleanup', not list(directory.iterdir()) and rc in (130,143))
            check(kind+' decryption audit interrupted', records()[-1]['outcome']=='INTERRUPTED')
        finally:os.close(fd)
                                                                                 
    vault=base/'.secure-file-manager/alice.files'
    before=set(vault.iterdir()); fd=watch(vault,0x100)
    try:
        c=spawn(['encrypt','alice',str(source)]);c.expect('(?i)password: ');c.sendline(pw)
        if not select.select([fd],[],[],20)[0]:raise AssertionError('No ciphertext temporary event')
        os.read(fd,65536);os.kill(c.pid,signal.SIGSTOP);time.sleep(0.05)
        check('encryption intercepted before publication',bool(list(vault.glob('.sfm-write-*'))))
        os.kill(c.pid,signal.SIGTERM);os.kill(c.pid,signal.SIGCONT);rc,text=finish(c)
        check('encryption cleanup preserves existing vault files',set(vault.iterdir())==before and rc==143)
    finally:os.close(fd)

    stored=vault/(fid+'.sfm');fd=watch(stored,0x2)            
    try:
        c=spawn(['delete','alice',fid]);c.expect('(?i)password: ');c.sendline(pw)
        if not select.select([fd],[],[],20)[0]:raise AssertionError('No overwrite event')
        os.read(fd,65536);os.kill(c.pid,signal.SIGSTOP);time.sleep(0.05)
        check('deletion intercepted during overwrite',stored.exists())
        os.kill(c.pid,signal.SIGTERM);os.kill(c.pid,signal.SIGCONT);rc,text=finish(c)
        check('interrupted deletion not reported successful',rc==143 and 'Stored file overwritten and deleted.' not in text and records()[-1]['outcome']=='INTERRUPTED')
    finally:os.close(fd)
    check('original plaintext retained',source.read_bytes()==b'P'*(16*1024*1024))
    print('Passed',passed,'interruption checks.')
finally:
    for c in children:
        if c.isalive():
            try:os.kill(c.pid,signal.SIGCONT)
            except ProcessLookupError:pass
            c.terminate(force=True)
    shutil.rmtree(base)