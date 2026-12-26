"""Local on-demand file inspection. No network or deletion unless explicitly requested."""
from __future__ import annotations
import argparse, hashlib, json, math, os, re, shutil, stat, subprocess, sys, tempfile, threading, time, uuid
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


def _reparse(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st,'st_file_attributes',0)&0x400)


def _absolute(path):
    return Path(os.path.abspath(os.fspath(path)))


def _ordinary_dirs(path, allow_missing=False):
    """Reject linked/reparse ancestors. Not a sandbox against hostile concurrent writes."""
    path=_absolute(path)
    for component in (*reversed(path.parents),path):
        try: st=component.lstat()
        except FileNotFoundError:
            if allow_missing: continue
            raise
        if _reparse(st) or not stat.S_ISDIR(st.st_mode):
            raise ValueError('unsafe linked or non-directory path component')


def regular(path: Path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or _reparse(st):
        raise ValueError('not a regular, non-reparse file')
    return st


def _identity(st): return (st.st_dev,st.st_ino)
def _version(st): return (_identity(st),st.st_size,st.st_mtime_ns,st.st_ctime_ns,st.st_nlink)


def _open_regular(path: Path):
    _ordinary_dirs(path.parent)
    before=regular(path)
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0))
    try:
        opened=os.fstat(fd)
        if _reparse(opened) or not stat.S_ISREG(opened.st_mode) or _version(opened)!=_version(before):
            raise ValueError('file changed before open')
        return os.fdopen(fd,'rb',buffering=0),opened
    except BaseException:
        os.close(fd);raise


def _verify_read(path,handle,before,size):
    if _version(os.fstat(handle.fileno()))!=_version(before) or _version(regular(path))!=_version(before) or size!=before.st_size:
        raise ValueError('file changed while reading')


def fingerprint(path: Path, limit=MAX_FILE, cancel=None):
    path=_absolute(path)
    if limit<0:raise ValueError('invalid file size limit')
    handle,before=_open_regular(path)
    h=hashlib.sha256();first=b'';read=0
    with handle:
        if before.st_size>limit:raise ValueError('file exceeds configured limit')
        while True:
            if cancel and cancel.is_set():raise InterruptedError('cancelled')
            b=handle.read(min(1024*1024,limit-read+1))
            if not b:break
            if not first:first=b[:64]
            read+=len(b)
            if read>limit:raise ValueError('file grew beyond configured limit')
            h.update(b)
        _verify_read(path,handle,before,read)
    return h.hexdigest(),read,first


def _read_json(path,limit):
    with_handle,before=_open_regular(path)
    with with_handle:
        if before.st_size>limit:raise ValueError('JSON file too large')
        raw=with_handle.read(limit+1)
        if len(raw)>limit:raise ValueError('JSON file grew beyond limit')
        _verify_read(path,with_handle,before,len(raw))
    return json.loads(raw.decode('utf-8'))


def load_hashes(path=None):
    rules={EICAR_SHA256:'EICAR harmless antivirus test file'}
    if path:
        data=_read_json(_absolute(path),16*1024*1024)
        if not isinstance(data,dict): raise ValueError('hash database must be a JSON object')
        for k,v in data.items():
            if not re.fullmatch('[a-fA-F0-9]{64}',k) or not isinstance(v,str) or not v.strip():
                raise ValueError('invalid SHA-256 entry')
            rules[k.lower()]=v[:200]
    return rules


def candidates(root: Path, excluded: Path, on_skip, cancel=None):
    if cancel and cancel.is_set():return
    _ordinary_dirs(root.parent)
    if root.is_symlink() or getattr(root.lstat(),'st_file_attributes',0)&0x400:
        raise ValueError('root must not be a symlink or reparse point')
    if root.is_file(): yield root; return
    if not root.is_dir(): raise ValueError('choose a regular file or directory')
    def onerror(e): on_skip(str(e))
    for here, dirs, names in os.walk(root, followlinks=False, onerror=onerror):
        if cancel and cancel.is_set():return
        folder=Path(here)
        kept=[]
        for d in dirs:
            if cancel and cancel.is_set():return
            p=folder/d
            try:
                if p.is_symlink() or getattr(p.lstat(),'st_file_attributes',0)&0x400 or p.resolve()==excluded:
                    on_skip(f'skipped directory: {p}'); continue
                kept.append(d)
            except OSError as e: on_skip(str(e))
        dirs[:]=kept
        for name in names:
            if cancel and cancel.is_set():return
            yield folder/name


MAX_ENGINE_OUTPUT=4*1024*1024


def _parse_clam_output(paths,out,returncode):
    result={str(x):('error','engine did not report a verdict') for x in paths}
    by_norm={}
    for p in paths:by_norm.setdefault(os.path.normcase(os.path.normpath(str(p))),[]).append(str(p))
    records={};ambiguous=set();observed_found=False
    for line in out.split('\n'):
        line=line.removesuffix('\r');matches=[];pos=-1
        while True:
            pos=line.find(': ',pos+1)
            if pos<0:break
            matches.extend((key,line[pos+2:]) for key in by_norm.get(os.path.normcase(os.path.normpath(line[:pos])),[]))
        if len(matches)!=1:
            if matches:ambiguous.update(key for key,_ in matches)
            continue
        key,detail=matches[0]
        if detail.endswith(' FOUND'):observed_found=True
        if detail=='OK':record=('not_detected','')
        elif detail.endswith(' FOUND') and detail.removesuffix(' FOUND').strip() and 'Heuristics.Limits.Exceeded' not in detail:
            record=('detected',detail.removesuffix(' FOUND')[:500])
        else:record=('error',detail[:300])
        records.setdefault(key,set()).add(record)
    for key,items in records.items():
        if key in ambiguous or len(items)!=1:result[key]=('error','ambiguous or conflicting engine verdicts')
        else:result[key]=next(iter(items))
    for key in ambiguous:result[key]=('error','ambiguous engine path or verdict')
    inconsistent=(returncode==0 and observed_found) or (returncode==1 and not observed_found)
    if inconsistent:return {key:('error','engine exit code conflicts with emitted verdicts') for key in result}
    if returncode not in (0,1):
        for k,(state,detail) in result.items():
            if state=='detected':result[k]=('detected_partial',detail)
            else:result[k]=('error','ClamAV failed/partial scan: '+detail[:200])
    return result


def clam_batch(engine: str, paths: list[Path], cancel, timeout=180):
    """One engine load per batch. Per-file verdicts are required, not inferred."""
    flags=getattr(subprocess,'CREATE_NO_WINDOW',0) if os.name=='nt' else 0
    result={str(x):('error','unsupported newline in path') for x in paths}
    valid=[x for x in paths if '\n' not in str(x) and '\r' not in str(x)]
    if not valid:return result
    if cancel.is_set():return {str(x):('error','cancelled') for x in paths}
    try:
        with tempfile.TemporaryDirectory(prefix='freeav-') as tmp, tempfile.TemporaryFile() as log:
            lst=Path(tmp)/'files.txt';lst.write_text('\n'.join(str(x) for x in valid)+'\n',encoding='utf-8')
            args=[engine,'--no-summary','--stdout','--alert-exceeds-max=yes','--follow-file-symlinks=0','--follow-dir-symlinks=0','--file-list='+str(lst)]
            if cancel.is_set():return {str(x):('error','cancelled') for x in paths}
            p=subprocess.Popen(args,stdout=log,stderr=subprocess.STDOUT,creationflags=flags)
            deadline=time.monotonic()+timeout
            try:
                while p.poll() is None:
                    if cancel.is_set() or time.monotonic()>deadline or os.fstat(log.fileno()).st_size>MAX_ENGINE_OUTPUT:
                        p.terminate()
                        try:p.wait(timeout=2)
                        except subprocess.TimeoutExpired:p.kill();p.wait()
                        return {str(x):('error','cancelled, engine timeout or output limit') for x in paths}
                    time.sleep(.05)
                log.seek(0);raw=log.read(MAX_ENGINE_OUTPUT+1)
                if len(raw)>MAX_ENGINE_OUTPUT:return {str(x):('error','engine output truncated') for x in paths}
                out=raw.decode('utf-8',errors='replace')
            finally:
                if p.poll() is None:p.kill();p.wait()
        result.update(_parse_clam_output(valid,out,p.returncode));return result
    except OSError as e:return {str(x):('error',str(e)) for x in paths}


def scan(root, *, hashes=None, use_hash=True, indicators=True, use_clam=True, engine=None, max_bytes=MAX_FILE, cancel=None, progress=None, excluded=None):
    cancel=cancel or threading.Event(); root=_absolute(root)
    excluded=(excluded or state_dir()).resolve()
    if root.resolve()==excluded or excluded in root.resolve().parents: raise ValueError('cannot scan quarantine/state directory')
    rules=load_hashes(hashes) if use_hash else {}
    engine=engine or shutil.which('clamscan') or shutil.which('clamscan.exe')
    r=Report(str(root),clam_available=bool(engine),clam_enabled=use_clam)
    if use_clam and not engine: r.notes.append('ClamAV is not installed; broad malware detection unavailable. No clean verdict is implied.')
    if not (use_hash or indicators or use_clam):
        r.notes.append('All modules are disabled.');return r
    def skipped(note):
        r.skipped+=1
        if len(r.notes)<100: r.notes.append(note)
    batch=[]
    def flush():
        if not batch:return
        if cancel.is_set():r.clam_errors+=len(batch);batch.clear();r.cancelled=True;return
        verdicts=clam_batch(engine,[q[0] for q in batch],cancel)
        for index,(q,d,n) in enumerate(batch):
            if cancel.is_set():r.cancelled=True;r.clam_errors+=len(batch)-index;break
            result,detail=verdicts.get(str(q),('error','missing engine verdict'))
            if result in ('detected','detected_partial','not_detected'):
                try:
                    now,_,_=fingerprint(q,max_bytes,cancel)
                    if now!=d:raise ValueError('file changed after engine scan')
                    if result in ('detected','detected_partial'):r.findings.append(Finding(str(q),d,n,'malware_match','ClamAV',detail))
                    if result=='detected_partial':
                        r.clam_errors+=1
                        if len(r.notes)<100:r.notes.append(f'{q}: engine reported a detection but batch exited with an error')
                except InterruptedError:r.cancelled=True;r.clam_errors+=len(batch)-index;break
                except (OSError,ValueError):r.clam_errors+=1;skipped(f'{q}: file changed before verdict')
            else:
                r.clam_errors+=1
                if len(r.notes)<100:r.notes.append(f'{q}: {detail}')
        batch.clear()
    for p in candidates(root,excluded,skipped,cancel):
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


def _rename_exclusive(source,destination):
    """Never replace an existing target. Fail closed if atomic no-replace is unavailable."""
    if os.name=='nt':
        # Windows Python os.rename raises FileExistsError for an existing target.
        if os.path.lexists(destination):raise FileExistsError('destination already exists')
        os.rename(source,destination);return
    if sys.platform.startswith('linux'):
        import ctypes as C
        libc=C.CDLL(None,use_errno=True)
        try:rename=libc.renameat2
        except AttributeError as exc:raise ValueError('exclusive rename not available on this platform') from exc
        rename.argtypes=[C.c_int,C.c_char_p,C.c_int,C.c_char_p,C.c_uint];rename.restype=C.c_int
        if rename(-100,os.fsencode(source),-100,os.fsencode(destination),1)!=0:
            error=C.get_errno();raise OSError(error,os.strerror(error),os.fspath(source),os.fspath(destination))
        return
    raise ValueError('exclusive rename not available on this platform')


def _metadata(path):
    if regular(path).st_nlink!=1:raise ValueError('linked quarantine metadata refused')
    data=_read_json(path,64*1024)
    if not isinstance(data,dict):raise ValueError('invalid quarantine metadata')
    original=data.get('original');digest=data.get('sha256');size=data.get('size');when=data.get('time')
    if not isinstance(original,str) or not original or len(original)>16384 or not isinstance(digest,str) or not re.fullmatch('[a-f0-9]{64}',digest) or type(size)!=int or not 0<=size<=MAX_FILE or type(when) not in (int,float) or not 0<=when<=1e12 or not math.isfinite(when):
        raise ValueError('invalid quarantine metadata')
    return {'original':original,'sha256':digest,'size':size,'time':when}


def quarantine(file, expected_hash, store=None):
    """Explicit same-volume exclusive move only; ordinary user-controlled paths only."""
    p=_absolute(file);store=_absolute(store or state_dir()/'quarantine')
    if not isinstance(expected_hash,str) or not re.fullmatch('[a-f0-9]{64}',expected_hash):raise ValueError('invalid file/hash')
    _ordinary_dirs(p.parent);_ordinary_dirs(store,allow_missing=True)
    if store==p or store in p.parents:raise ValueError('already in quarantine')
    before=regular(p)
    if before.st_nlink!=1:raise ValueError('hard-linked file not supported')
    d,n,_=fingerprint(p)
    if d!=expected_hash or _version(regular(p))!=_version(before):raise ValueError('file no longer matches selected finding')
    store.mkdir(parents=True,exist_ok=True,mode=0o700);_ordinary_dirs(store)
    if store.stat().st_dev!=before.st_dev:raise ValueError('quarantine on a different drive: choose a same-volume store')
    entry=store/uuid.uuid4().hex;entry.mkdir(mode=0o700);_ordinary_dirs(entry)
    blob=entry/'payload.quarantine';meta=entry/'metadata.json';moved=False;wrong_identity=False
    try:
        with meta.open('x',encoding='utf-8') as handle:json.dump({'original':str(p),'sha256':d,'size':n,'time':time.time()},handle,ensure_ascii=False)
        again,_,_=fingerprint(p)
        if again!=d or _version(regular(p))!=_version(before):raise ValueError('file changed before move')
        _rename_exclusive(p,blob);moved=True
        wrong_identity=_identity(regular(blob))!=_identity(before)
        if wrong_identity:raise ValueError('quarantined file identity differs from selection')
        moved_hash,_,_=fingerprint(blob)
        if moved_hash!=d:raise ValueError('quarantined file content differs from selection')
        return entry.name
    except Exception:
        # A concurrent same-user path swap cannot be ruled out. Roll back only to a
        # still-absent source using no-replace. If rollback is unsafe retain the blob.
        if moved:
            # Never automatically restore an unverified selected payload. Roll back
            # only if the moved object's identity proves it was the wrong file.
            if not wrong_identity:raise ValueError('quarantine could not verify moved payload; retained for manual recovery')
            try:
                _ordinary_dirs(p.parent);_rename_exclusive(blob,p)
            except (OSError,ValueError):raise ValueError('quarantine could not verify move; payload retained for manual recovery')
        if not os.path.lexists(blob):
            meta.unlink(missing_ok=True)
            try:entry.rmdir()
            except OSError:pass
        raise


def list_quarantine(store=None):
    store=_absolute(store or state_dir()/'quarantine');out=[]
    try:_ordinary_dirs(store)
    except FileNotFoundError:return out
    except (OSError,ValueError):return out
    for p in store.iterdir():
        try:
            if not re.fullmatch('[a-f0-9]{32}',p.name):continue
            _ordinary_dirs(p);m=_metadata(p/'metadata.json')
            blob_stat=regular(p/'payload.quarantine')
            if blob_stat.st_nlink==1 and blob_stat.st_size==m['size']:out.append(dict(id=p.name,**m))
        except (OSError,ValueError,TypeError,RecursionError):continue
    return out


def restore(identifier, destination, store=None):
    """Copy verified bytes from one source handle to a NEW user-selected path."""
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9]{32}',identifier):raise ValueError('invalid quarantine ID')
    store=_absolute(store or state_dir()/'quarantine');entry=store/identifier;_ordinary_dirs(entry)
    blob=entry/'payload.quarantine';meta=_metadata(entry/'metadata.json');dest=_absolute(destination);_ordinary_dirs(dest.parent)
    created_identity=None;source,before=_open_regular(blob)
    try:
        with source:
            if before.st_nlink!=1 or before.st_size!=meta['size'] or before.st_size>MAX_FILE:raise ValueError('quarantine payload size/link mismatch')
            # Verify from this handle before creating a destination, then rewind the
            # same descriptor and hash the copy again to detect concurrent changes.
            original_hash=hashlib.sha256();verified_read=0
            while True:
                block=source.read(min(1024*1024,MAX_FILE-verified_read+1))
                if not block:break
                verified_read+=len(block)
                if verified_read>MAX_FILE:raise ValueError('quarantine payload grew beyond limit')
                original_hash.update(block)
            _verify_read(blob,source,before,verified_read)
            if original_hash.hexdigest()!=meta['sha256']:raise ValueError('quarantine payload hash mismatch')
            source.seek(0)
            fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0),0o600)
            try:created_identity=_identity(os.fstat(fd));target=os.fdopen(fd,'wb')
            except BaseException:os.close(fd);raise
            h=hashlib.sha256();read=0
            with target:
                while True:
                    block=source.read(min(1024*1024,MAX_FILE-read+1))
                    if not block:break
                    read+=len(block)
                    if read>MAX_FILE:raise ValueError('quarantine payload grew beyond limit')
                    h.update(block);target.write(block)
                _verify_read(blob,source,before,read)
                if h.hexdigest()!=meta['sha256']:raise ValueError('quarantine payload hash mismatch')
            if _identity(regular(dest))!=created_identity or fingerprint(dest)[0]!=meta['sha256']:raise ValueError('restored copy failed verification')
    except Exception:
        # Only clean up a file created by this operation, never an existing path or
        # a replacement of our newly created path. Original quarantine copy is retained.
        if created_identity is not None:
            try:
                if _identity(regular(dest))==created_identity:dest.unlink()
            except (OSError,ValueError):pass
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
            return 130 if r.cancelled else 1 if r.findings else 2 if r.skipped or r.clam_errors or (r.clam_enabled and not r.clam_available) or (a.no_clam and a.no_indicators and a.no_hashes) else 0
        if a.command=='quarantine': print(quarantine(a.file,a.sha256,a.store))
        if a.command=='list': print(json.dumps(list_quarantine(a.store),ensure_ascii=False,indent=2))
        if a.command=='restore': print(restore(a.id,a.destination,a.store))
        return 0
    except KeyboardInterrupt:print('Scan cancelled.',file=sys.stderr);return 130
    except (OSError,ValueError,RuntimeError) as e: print(f'Error: {e}',file=sys.stderr);return 2

if __name__=='__main__': raise SystemExit(main())
