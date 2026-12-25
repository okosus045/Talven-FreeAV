import hashlib,json,os,subprocess,sys,tempfile,threading,unittest
from pathlib import Path
from unittest.mock import patch
import freeav

class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name)
        self.scanroot=self.root/'target';self.scanroot.mkdir();self.store=self.root/'q'
    def tearDown(self): self.tmp.cleanup()
    def file(self,name,body=b'hello'):
        p=self.scanroot/name;p.write_bytes(body);return p
    def scan(self,**kwargs): return freeav.scan(self.scanroot,use_clam=False,excluded=self.root/'private',**kwargs)
    def test_benign(self):
        self.file('note.txt');r=self.scan();self.assertEqual((r.inspected,len(r.findings),r.skipped),(1,0,0))
    def test_double_extension(self):
        self.file('report.pdf.exe');r=self.scan();self.assertEqual(r.findings[0].level,'suspicious')
    def test_pe_mismatch(self):
        self.file('photo.png',b'MZhello');self.assertEqual(len(self.scan().findings),1)
    def test_known_local_hash(self):
        p=self.file('data.txt');db=self.root/'rules.json';db.write_text(json.dumps({hashlib.sha256(p.read_bytes()).hexdigest():'synthetic test rule'}));r=self.scan(hashes=db);self.assertEqual(r.findings[0].level,'hash_match')
    def test_invalid_rules(self):
        db=self.root/'bad.json';db.write_text('{"wrong":"rule"}');self.assertRaises(ValueError,self.scan,hashes=db)
    def test_disabled_modules(self):
        self.file('x.pdf.exe');r=self.scan(use_hash=False,indicators=False);self.assertEqual(len(r.findings),0);self.assertTrue(r.notes)
    def test_file_limit(self):
        self.file('large',b'12345');r=self.scan(max_bytes=2);self.assertEqual((r.inspected,r.skipped),(0,1))
    def test_symlink_skipped(self):
        p=self.file('file.txt')
        try:(self.scanroot/'link.txt').symlink_to(p)
        except OSError:self.skipTest('symlinks unavailable')
        r=self.scan();self.assertEqual((r.inspected,r.skipped),(1,1))
    def test_cancel_before_scan(self):
        self.file('x');flag=threading.Event();flag.set();r=self.scan(cancel=flag);self.assertTrue(r.cancelled);self.assertEqual(r.inspected,0)
    def test_quarantine_and_restore(self):
        p=self.file('suspect.pdf.exe');digest=freeav.fingerprint(p)[0];key=freeav.quarantine(p,digest,self.store);self.assertFalse(p.exists());items=freeav.list_quarantine(self.store);self.assertEqual(items[0]['sha256'],digest);restored=self.root/'restore';freeav.restore(key,restored,self.store);self.assertEqual(restored.read_bytes(),b'hello');self.assertTrue((self.store/key/'payload.quarantine').exists());self.assertRaises(FileExistsError,freeav.restore,key,restored,self.store)
    def test_quarantine_changed(self):
        p=self.file('x');digest=freeav.fingerprint(p)[0];p.write_bytes(b'changed');self.assertRaises(ValueError,freeav.quarantine,p,digest,self.store);self.assertTrue(p.exists())
    def test_quarantine_hardlink_refused(self):
        p=self.file('x');p2=self.scanroot/'y'
        try:os.link(p,p2)
        except OSError:self.skipTest('hardlinks unavailable')
        self.assertRaises(ValueError,freeav.quarantine,p,freeav.fingerprint(p)[0],self.store)
    def test_restore_tamper(self):
        p=self.file('x');key=freeav.quarantine(p,freeav.fingerprint(p)[0],self.store);(self.store/key/'payload.quarantine').write_bytes(b'tampered');self.assertRaises(ValueError,freeav.restore,key,self.root/'restore',self.store)
    def test_missing_engine(self):
        self.file('x');
        with patch('freeav.shutil.which',return_value=None):r=freeav.scan(self.scanroot,use_clam=True)
        self.assertFalse(r.clam_available);self.assertTrue(any('not installed' in n for n in r.notes))
    def test_mock_clam_report(self):
        p=self.file('x')
        with patch('freeav.clam_batch',return_value={str(p):('detected','SyntheticFixture.Test')}) as engine:
            r=freeav.scan(self.scanroot,engine='mock',use_clam=True)
        self.assertEqual(r.findings[0].level,'malware_match');self.assertEqual(engine.call_count,1)
    def test_engine_batch_real_subprocess_fixture(self):
        if os.name=='nt':self.skipTest('POSIX test helper')
        a=self.file('a');b=self.file('b')
        script=self.root/'engine';script.write_text('#!'+sys.executable+'\nimport sys\nfrom pathlib import Path\np=next(x.split("=",1)[1] for x in sys.argv if x.startswith("--file-list="))\nfor f in Path(p).read_text().splitlines():print(f+ (": SyntheticFixture.Test FOUND" if f.endswith("/b") else ": OK"))\nsys.exit(1)\n');script.chmod(0o700)
        r=freeav.scan(self.scanroot,engine=str(script),use_clam=True)
        self.assertEqual(r.clam_errors,0);self.assertEqual(len(r.findings),1);self.assertEqual(r.findings[0].path,str(b))
    def test_engine_bad_exit(self):
        p=self.file('x')
        with patch('freeav.clam_batch',return_value={str(p):('error','bad DB')}):r=freeav.scan(self.scanroot,engine='mock')
        self.assertEqual(r.clam_errors,1);self.assertEqual(len(r.findings),0)
    def test_cli_json(self):
        self.file('x.pdf.exe');r=subprocess.run([sys.executable,'freeav.py','scan',str(self.scanroot),'--no-clam','--json'],capture_output=True,text=True);self.assertEqual(r.returncode,1);self.assertEqual(json.loads(r.stdout)['findings'][0]['level'],'suspicious')
    def test_gui_import(self):
        import app;self.assertTrue(callable(app.main))

if __name__=='__main__':unittest.main()
