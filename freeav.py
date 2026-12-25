"""Local on-demand file inspection. No network or deletion unless explicitly requested."""
from __future__ import annotations
import argparse, hashlib, json, os, re, shutil, stat, subprocess, sys, tempfile, threading, time, uuid
from dataclasses import asdict, dataclass
from pathlib import Path

VERSION = '0.1.0'
MAX_FILE = 100 * 1024 * 1024
# Block executable lookalikes; these findings are indicators, never malware verdicts.
EXEC = {'.exe','.scr','.com','.bat','.cmd','.ps1','.vbs','.js','.jse','.wsf','.msi','.lnk','.pif'}
DOC = {'.pdf','.jpg','.jpeg','.png','.gif','.mp4','.txt','.doc','.docx','.xlsx','.zip'}
EICAR_SHA256 = '275a021bbfb6489e54d471899f7dbd1663fc695ec2fe2ddf43e7f00fce0f3db8'

@dataclass(frozen=True)
class Finding:
    path: str
    sha256: str
    size: int
    level: str
    source: str
    message: str

@dataclass
class Report:
    root: str
    inspected: int = 0
    skipped: int = 0
    findings: list[Finding] = None
    notes: list[str] = None
    cancelled: bool = False
    clam_available: bool = False
    clam_enabled: bool = False
    clam_errors: int = 0
    def __post_init__(self):
        if self.findings is None: self.findings=[]
        if self.notes is None: self.notes=[]
    def to_json(self): return json.dumps(asdict(self), ensure_ascii=False, indent=2)


def state_dir():
    base = Path(os.environ.get('LOCALAPPDATA', str(Path.home()/'.local'/'share')))
    return base/'TalvenFreeAV'


def regular(path: Path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or path.is_symlink() or getattr(st,'st_file_attributes',0)&0x400:
        raise ValueError('not a regular, non-reparse file')
    return st


def fingerprint(path: Path, limit=MAX_FILE, cancel=None):
    before=regular(path)
    if before.st_size>limit: raise ValueError('file exceeds configured limit')
    h=hashlib.sha256(); first=b''; read=0
    with path.open('rb') as f:
        while True:
            if cancel and cancel.is_set(): raise InterruptedError('cancelled')
            b=f.read(1024*1024)
            if not b: break
            if not first: first=b[:64]
            read+=len(b)
            if read>limit: raise ValueError('file grew beyond configured limit')
            h.update(b)
    after=regular(path)
    if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns) or read!=before.st_size:
        raise ValueError('file changed while reading')
    return h.hexdigest(), read, first


def load_hashes(path=None):
    rules={EICAR_SHA256:'EICAR harmless antivirus test file'}
    if path:
        data=json.loads(Path(path).read_text(encoding='utf-8'))
        if not isinstance(data,dict): raise ValueError('hash database must be a JSON object')
        for k,v in data.items():
            if not re.fullmatch('[a-fA-F0-9]{64}',k) or not isinstance(v,str) or not v.strip():
                raise ValueError('invalid SHA-256 entry')
            rules[k.lower()]=v[:200]
    return rules


def candidates(root: Path, excluded: Path, on_skip):
    if root.is_symlink() or getattr(root.lstat(),'st_file_attributes',0)&0x400:
        raise ValueError('root must not be a symlink or reparse point')
    if root.is_file(): yield root; return
    if not root.is_dir(): raise ValueError('choose a regular file or directory')
    def onerror(e): on_skip(str(e))
    for here, dirs, names in os.walk(root, followlinks=False, onerror=onerror):
        folder=Path(here)
        kept=[]
        for d in dirs:
            p=folder/d
            try:
                if p.is_symlink() or getattr(p.lstat(),'st_file_attributes',0)&0x400 or p.resolve()==excluded:
                    on_skip(f'skipped directory: {p}'); continue
                kept.append(d)
            except OSError as e: on_skip(str(e))
        dirs[:]=kept
        for name in names: yield folder/name


def clam_batch(engine: str, paths: list[Path], cancel, timeout=180):
    """One engine load per batch. Per-file verdicts are required, not inferred."""
    flags=getattr(subprocess,'CREATE_NO_WINDOW',0) if os.name=='nt' else 0
    result={str(x):('error','engine did not report a verdict') for x in paths}
    valid=[x for x in paths if '\n' not in str(x) and '\r' not in str(x)]
    for x in paths:
        if x not in valid: result[str(x)]=('error','unsupported newline in path')
    if not valid: return result
    try:
        with tempfile.TemporaryDirectory(prefix='freeav-') as tmp, tempfile.TemporaryFile() as log:
            lst=Path(tmp)/'files.txt'; lst.write_text('\n'.join(str(x) for x in valid)+'\n',encoding='utf-8')
            args=[engine,'--no-summary','--stdout','--alert-exceeds-max=yes','--follow-file-symlinks=0','--follow-dir-symlinks=0','--file-list='+str(lst)]
            p=subprocess.Popen(args,stdout=log,stderr=subprocess.STDOUT,creationflags=flags)
            deadline=time.monotonic()+timeout
            try:
                while p.poll() is None:
                    if cancel.is_set() or time.monotonic()>deadline:
                        p.terminate()
                        try: p.wait(timeout=2)
                        except subprocess.TimeoutExpired: p.kill(); p.wait()
                        return {str(x):('error','cancelled or engine timed out') for x in paths}
                    time.sleep(.05)
                log.seek(0); out=log.read(4*1024*1024).decode('utf-8',errors='replace')
            finally:
                if p.poll() is None: p.kill(); p.wait()
        by_norm={os.path.normcase(os.path.normpath(str(x))):str(x) for x in valid}
        for line in out.splitlines():
            if ': ' not in line: continue
            name,detail=line.rsplit(': ',1); key=by_norm.get(os.path.normcase(os.path.normpath(name)))
            if key is None: continue
            if detail=='OK' and p.returncode in (0,1): result[key]=('not_detected','')
            elif detail.endswith(' FOUND') and 'Heuristics.Limits.Exceeded' not in detail:
                result[key]=('detected',detail.removesuffix(' FOUND')[:500])
            else: result[key]=('error',detail[:300])
        if p.returncode not in (0,1):
            for k,(state,detail) in result.items():
                if state!='detected': result[k]=('error', 'ClamAV failed/partial scan: '+detail[:200])
        return result
    except OSError as e:
        return {str(x):('error',str(e)) for x in paths}


def scan(root, *, hashes=None, use_hash=True, indicators=True, use_clam=True, engine=None, max_bytes=MAX_FILE, cancel=None, progress=None, excluded=None):
    cancel=cancel or threading.Event(); root=Path(root).absolute()
    excluded=(excluded or state_dir()).resolve()
    if root.resolve()==excluded or excluded in root.resolve().parents: raise ValueError('cannot scan quarantine/state directory')
    rules=load_hashes(hashes) if use_hash else {}
    engine=engine or shutil.which('clamscan') or shutil.which('clamscan.exe')
    r=Report(str(root),clam_available=bool(engine),clam_enabled=use_clam)
    if use_clam and not engine: r.notes.append('ClamAV is not installed; broad malware detection unavailable. No clean verdict is implied.')
    if not (use_hash or indicators or use_clam): r.notes.append('All modules are disabled.')
    def skipped(note):
        r.skipped+=1
        if len(r.notes)<100: r.notes.append(note)
    batch=[]
    def flush():
        if not batch: return
        if cancel.is_set():
            r.clam_errors+=len(batch); batch.clear(); return
        verdicts=clam_batch(engine,[q[0] for q in batch],cancel)
        for q,d,n in batch:
            result,detail=verdicts[str(q)]
            if result=='detected':
                try:
                    now,_,_=fingerprint(q,max_bytes,cancel)
                    if now!=d: raise ValueError('file changed after engine scan')
                    r.findings.append(Finding(str(q),d,n,'malware_match','ClamAV',detail))
                except (OSError,ValueError): r.clam_errors+=1; skipped(f'{q}: file changed before verdict')
            elif result=='error':
                r.clam_errors+=1
                if len(r.notes)<100: r.notes.append(f'{q}: {detail}')
        batch.clear()
    for p in candidates(root,excluded,skipped):
        if cancel.is_set(): r.cancelled=True; break
        try: d,n,head=fingerprint(p,max_bytes,cancel)
        except InterruptedError: r.cancelled=True; break
        except (OSError,ValueError) as e: skipped(f'{p}: {e}'); continue
        r.inspected+=1
        def add(level,source,message): r.findings.append(Finding(str(p),d,n,level,source,message))
        if d in rules: add('test' if d==EICAR_SHA256 else 'hash_match','local SHA-256',rules[d])
        if indicators:
            suffixes=[x.lower() for x in p.suffixes]
            if len(suffixes)>1 and suffixes[-1] in EXEC and suffixes[-2] in DOC:
                add('suspicious','filename indicator','Double extension can disguise an executable')
            if head.startswith(b'MZ') and p.suffix.lower() not in EXEC|{'.dll','.sys','.ocx','.cpl','.drv','.efi'}:
                add('suspicious','format indicator','PE-style header with unexpected extension')
        if use_clam and engine and not cancel.is_set():
            batch.append((p,d,n))
            if len(batch)>=128: flush()
        if progress: progress(r.inspected,r.skipped,p,len(r.findings))
    flush()
    if cancel.is_set(): r.cancelled=True
    return r


def quarantine(file, expected_hash, store=None):
    """Explicit, reversible same-volume move only. Never delete or overwrite a target."""
    p=Path(file).absolute(); store=Path(store or state_dir()/'quarantine')
    if p.is_symlink() or not re.fullmatch('[a-f0-9]{64}',expected_hash): raise ValueError('invalid file/hash')
    resolved=p.resolve(); target=store.resolve()
    if target==resolved or target in resolved.parents: raise ValueError('already in quarantine')
    d,n,_=fingerprint(p)
    if d!=expected_hash: raise ValueError('file no longer matches selected finding')
    if regular(p).st_nlink!=1: raise ValueError('hard-linked file not supported')
    store.mkdir(parents=True,exist_ok=True,mode=0o700)
    if store.is_symlink() or getattr(store.lstat(),'st_file_attributes',0)&0x400: raise ValueError('unsafe quarantine directory')
    if store.stat().st_dev!=p.stat().st_dev: raise ValueError('quarantine on a different drive: choose a same-volume store')
    entry=store/uuid.uuid4().hex; entry.mkdir(mode=0o700)
    blob=entry/'payload.quarantine'; meta=entry/'metadata.json'
    try:
        meta.write_text(json.dumps({'original':str(p),'sha256':d,'size':n,'time':time.time()},ensure_ascii=False),encoding='utf-8')
        again,_,_=fingerprint(p)
        if again!=d: raise ValueError('file changed before move')
        os.rename(p,blob)
        moved,_,_=fingerprint(blob)
        if moved!=d: raise ValueError('quarantined file differs; retained for manual recovery')
        return entry.name
    except Exception:
        if not blob.exists():
            meta.unlink(missing_ok=True); entry.rmdir()
        raise


def list_quarantine(store=None):
    store=Path(store or state_dir()/'quarantine'); out=[]
    if not store.is_dir(): return out
    for p in store.iterdir():
        try:
            if p.is_symlink() or not re.fullmatch('[a-f0-9]{32}',p.name): continue
            m=json.loads((p/'metadata.json').read_text(encoding='utf-8'))
            if (p/'payload.quarantine').is_file(): out.append(dict(id=p.name,**m))
        except (OSError,ValueError,TypeError): continue
    return out


def restore(identifier, destination, store=None):
    """Copy to a NEW user-selected path; leave original quarantine copy intact."""
    if not re.fullmatch('[a-f0-9]{32}',identifier): raise ValueError('invalid quarantine ID')
    store=Path(store or state_dir()/'quarantine'); entry=store/identifier
    if entry.is_symlink(): raise ValueError('unsafe quarantine entry')
    blob=entry/'payload.quarantine'; meta=json.loads((entry/'metadata.json').read_text(encoding='utf-8'))
    d,_,_=fingerprint(blob)
    if d!=meta['sha256']: raise ValueError('quarantine payload hash mismatch')
    dest=Path(destination).absolute()
    if dest.exists() or dest.is_symlink(): raise FileExistsError('destination already exists')
    created=False
    try:
        with blob.open('rb') as a, dest.open('xb') as b:
            created=True; shutil.copyfileobj(a,b,1024*1024)
        if fingerprint(dest)[0]!=d: raise ValueError('restored copy failed verification')
    except Exception:
        if created: dest.unlink(missing_ok=True)
        raise
    return dest


def main(argv=None):
    parser=argparse.ArgumentParser(description='Talven FreeAV — local on-demand second-opinion scanner')
    sub=parser.add_subparsers(dest='command',required=True)
    cmd=sub.add_parser('scan'); cmd.add_argument('path'); cmd.add_argument('--hashes'); cmd.add_argument('--no-clam',action='store_true'); cmd.add_argument('--no-indicators',action='store_true'); cmd.add_argument('--no-hashes',action='store_true'); cmd.add_argument('--json',action='store_true')
    cmd=sub.add_parser('quarantine');cmd.add_argument('file');cmd.add_argument('--sha256',required=True);cmd.add_argument('--store')
    cmd=sub.add_parser('list');cmd.add_argument('--store')
    cmd=sub.add_parser('restore');cmd.add_argument('id');cmd.add_argument('destination');cmd.add_argument('--store')
    sub.add_parser('gui')
    a=parser.parse_args(argv)
    try:
        if a.command=='gui': from app import main as gui; gui(); return 0
        if a.command=='scan':
            r=scan(a.path,hashes=a.hashes,use_hash=not a.no_hashes,indicators=not a.no_indicators,use_clam=not a.no_clam)
            if a.json: print(r.to_json())
            else:
                print(f'Inspected {r.inspected}; skipped {r.skipped}; findings {len(r.findings)}; engine errors {r.clam_errors}.')
                for f in r.findings: print(f'{f.level}: {f.path} — {f.message}')
                for s in r.notes: print('Note:',s)
                print('No absence-of-malware guarantee.')
            return 1 if r.findings else 2 if r.skipped or r.clam_errors or (r.clam_enabled and not r.clam_available) else 0
        if a.command=='quarantine': print(quarantine(a.file,a.sha256,a.store))
        if a.command=='list': print(json.dumps(list_quarantine(a.store),ensure_ascii=False,indent=2))
        if a.command=='restore': print(restore(a.id,a.destination,a.store))
        return 0
    except (OSError,ValueError,RuntimeError) as e: print(f'Error: {e}',file=sys.stderr);return 2

if __name__=='__main__': raise SystemExit(main())
