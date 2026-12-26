import json,os,subprocess,sys,tempfile,threading,unittest
from pathlib import Path
from unittest.mock import patch
import freeav

class SafetyRegressions(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def file(self,name,body=b'harmless fixture'):
        p=self.root/name;p.write_bytes(body);return p
    def test_open_descriptor_identity_mismatch(self):
        selected=self.file('selected');other=self.file('other',b'other harmless fixture');actual_open=os.open
        def substitute(path,flags,*args,**kwargs):return actual_open(other,flags,*args,**kwargs)
        with patch('freeav.os.open',side_effect=substitute):
            with self.assertRaises(ValueError):freeav.fingerprint(selected)
    def test_linked_ancestor_read_refused(self):
        real=self.root/'real';real.mkdir();(real/'file').write_bytes(b'harmless')
        link=self.root/'link'
        try:link.symlink_to(real,target_is_directory=True)
        except OSError:self.skipTest('links unavailable')
        with self.assertRaises(ValueError):freeav.fingerprint(link/'file')
    def test_exclusive_rename_never_overwrites(self):
        a=self.file('a',b'first');b=self.file('b',b'second')
        with self.assertRaises((OSError,ValueError)):freeav._rename_exclusive(a,b)
        self.assertEqual(a.read_bytes(),b'first');self.assertEqual(b.read_bytes(),b'second')
    def test_mock_windows_rename_no_replace(self):
        a=self.file('a');b=self.file('b');new=str(self.root/'new')
        with patch('freeav.os.name','nt'),patch('freeav.os.rename') as rename:
            with self.assertRaises(FileExistsError):freeav._rename_exclusive(a,b)
            rename.assert_not_called();freeav._rename_exclusive(a,new);rename.assert_called_once()
    def test_quarantine_store_linked_ancestor_refused(self):
        p=self.file('selected');real=self.root/'real';real.mkdir();link=self.root/'link'
        try:link.symlink_to(real,target_is_directory=True)
        except OSError:self.skipTest('links unavailable')
        with self.assertRaises(ValueError):freeav.quarantine(p,freeav.fingerprint(p)[0],link/'q')
        self.assertTrue(p.exists());self.assertFalse((real/'q').exists())
    def test_quarantine_wrong_identity_rolls_back_no_replace(self):
        p=self.file('selected',b'original harmless');d=freeav.fingerprint(p)[0];side=self.root/'side';original_rename=freeav._rename_exclusive;calls=0
        def race(src,dest):
            nonlocal calls;calls+=1
            if calls==1:
                os.rename(p,side);p.write_bytes(b'other harmless')
            original_rename(src,dest)
        with patch('freeav._rename_exclusive',side_effect=race):
            with self.assertRaises(ValueError):freeav.quarantine(p,d,self.root/'q')
        self.assertEqual(p.read_bytes(),b'other harmless');self.assertEqual(side.read_bytes(),b'original harmless');self.assertEqual(calls,2)
    def test_quarantine_changed_payload_retained_not_restored(self):
        p=self.file('selected',b'original harmless');d=freeav.fingerprint(p)[0];original_rename=freeav._rename_exclusive
        def mutate(src,dest):original_rename(src,dest);Path(dest).write_bytes(b'changed harmless')
        with patch('freeav._rename_exclusive',side_effect=mutate):
            with self.assertRaisesRegex(ValueError,'retained'):freeav.quarantine(p,d,self.root/'q')
        self.assertFalse(p.exists());entries=list((self.root/'q').iterdir());self.assertEqual(len(entries),1);self.assertEqual((entries[0]/'payload.quarantine').read_bytes(),b'changed harmless')
    def test_metadata_symlink_refused(self):
        p=self.file('selected');store=self.root/'q';key=freeav.quarantine(p,freeav.fingerprint(p)[0],store);meta=store/key/'metadata.json';outside=self.file('private.json',meta.read_bytes());meta.unlink()
        try:meta.symlink_to(outside)
        except OSError:self.skipTest('links unavailable')
        self.assertEqual(freeav.list_quarantine(store),[])
        with self.assertRaises(ValueError):freeav.restore(key,self.root/'output',store)
        self.assertFalse((self.root/'output').exists());self.assertTrue(outside.exists())
    def test_restore_hardlinked_payload_refused(self):
        p=self.file('selected');store=self.root/'q';key=freeav.quarantine(p,freeav.fingerprint(p)[0],store);blob=store/key/'payload.quarantine';other=self.root/'alias'
        try:os.link(blob,other)
        except OSError:self.skipTest('hardlinks unavailable')
        self.assertEqual(freeav.list_quarantine(store),[])
        with self.assertRaises(ValueError):freeav.restore(key,self.root/'output',store)
        self.assertFalse((self.root/'output').exists());self.assertTrue(blob.exists());self.assertTrue(other.exists())
    def test_restore_linked_destination_parent_refused(self):
        p=self.file('selected');store=self.root/'q';key=freeav.quarantine(p,freeav.fingerprint(p)[0],store);real=self.root/'real';real.mkdir();link=self.root/'link'
        try:link.symlink_to(real,target_is_directory=True)
        except OSError:self.skipTest('links unavailable')
        with self.assertRaises(ValueError):freeav.restore(key,link/'out',store)
        self.assertFalse((real/'out').exists())
    def test_parse_signature_delimiter(self):
        p=self.root/'fixture.txt';result=freeav._parse_clam_output([p],str(p)+': Synthetic: Fixture FOUND\n',1)
        self.assertEqual(result[str(p)],('detected','Synthetic: Fixture'))
    def test_parse_conflicting_verdicts_not_clean(self):
        p=self.root/'fixture.txt';result=freeav._parse_clam_output([p],str(p)+': Synthetic FOUND\n'+str(p)+': OK\n',1)
        self.assertEqual(result[str(p)][0],'error')
    def test_parse_inconsistent_exit(self):
        p=self.root/'fixture.txt';self.assertEqual(freeav._parse_clam_output([p],str(p)+': Synthetic FOUND\n',0)[str(p)][0],'error');self.assertEqual(freeav._parse_clam_output([p],str(p)+': OK\n',1)[str(p)][0],'error')
    def test_ambiguous_path_prefix_fails_closed(self):
        a=self.root/'a';b=self.root/'a: b';result=freeav._parse_clam_output([a,b],str(b)+': Synthetic FOUND\n',1)
        self.assertTrue(all(v[0]=='error' for v in result.values()))
    def test_limit_alert_not_match(self):
        p=self.root/'fixture.txt';result=freeav._parse_clam_output([p],str(p)+': Heuristics.Limits.Exceeded.MaxFileSize FOUND\n',1);self.assertEqual(result[str(p)][0],'error')
    def test_partial_engine_exit_detection_flagged(self):
        p=self.root/'fixture.txt';result=freeav._parse_clam_output([p],str(p)+': Synthetic FOUND\n',2);self.assertEqual(result[str(p)][0],'detected_partial')
    def test_cancel_before_engine_spawn(self):
        p=self.file('fixture');flag=threading.Event();flag.set()
        with patch('freeav.subprocess.Popen') as popen:r=freeav.clam_batch('mock',[p],flag);popen.assert_not_called();self.assertEqual(r[str(p)][0],'error')
    def test_post_engine_clean_changed_marked_error(self):
        p=self.file('fixture');target=self.root/'target';target.mkdir();p.rename(target/'fixture');p=target/'fixture'
        def engine(*args):p.write_bytes(b'changed');return {str(p):('not_detected','')}
        with patch('freeav.clam_batch',side_effect=engine):report=freeav.scan(target,engine='mock',excluded=self.root/'state')
        self.assertEqual(report.clam_errors,1);self.assertEqual(report.skipped,1)
    def test_cli_disabled_not_success(self):
        p=self.file('fixture');r=subprocess.run([sys.executable,'freeav.py','scan',str(p),'--no-clam','--no-indicators','--no-hashes','--json'],capture_output=True,text=True,timeout=5);self.assertEqual(r.returncode,2);self.assertEqual(json.loads(r.stdout)['inspected'],0)

if __name__=='__main__':unittest.main()
