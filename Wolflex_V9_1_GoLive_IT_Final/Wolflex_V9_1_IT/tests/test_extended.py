"""Pricing regression, PDF, crypto backup, and browser-JS syntax (synthetic data)."""
import unittest, copy, subprocess, re, json, os, tempfile, sqlite3, sys, uuid, hashlib
from decimal import Decimal
from pathlib import Path
from contextlib import closing
from test_api import app, Client, PW, NEW
ROOT=Path(__file__).resolve().parents[1]
def sample():
 f=dict(clientName='شركة الاختبار التقنية',contactName='موظف تجريبي',phone='0501234567',agent='staff',clientType='شركة',size='small',branches='1-3',branchDiff='no',cases='none',city='الرياض',activity='خدمات تجريبية',brief='طلب استشارات وتجربة إصدار عرض سعر متعدد الصفحات',legalOn='no',ipOn='no',residencyOn='no',foreignOn='no',finalDiscount='0',counter={'packages':[],'events':[],'updates':[]},resProduct='limited',resLocation='داخل السعودية',resDocs='تحتاج استكمال',foreignCountry='السعودية',foreignEntity='شركة ذات مسؤولية محدودة')
 for i in range(5):f['foreignDoc'+str(i)]='قيد التجهيز'
 for i in range(9):f['foreignGov'+str(i)+'Enabled']='no'
 return {'id':'wfx-'+str(uuid.uuid4()),'fileType':'wolflex-assessment','version':9,'form':f,'policy':app.POLICY,'selected':{},'step':'results'}
class Extended(unittest.TestCase):
 def test_all_catalog_prices(self):
  self.assertEqual(len(app.POLICY['services']),52)
  for item in app.POLICY['services']:
   for tier in ('small','medium','large'):
    with self.subTest(service=item['id'],tier=tier):
     s=sample();f=s['form'];f['size']=tier;f[item['category']+'On']='yes';price=item['prices'][['small','medium','large'].index(tier)];custom='123.45' if price is None else '';s['selected'][item['id']]={'on':True,'qty':'2','discount':'5','custom':custom,'gov':'12.50'};f['finalDiscount']='2';app.enforce_discount(s,'employee');t=app.totals(s);unit=Decimal(str(price if price is not None else custom));net=app.r2(unit*2*Decimal('.95'));net-=app.r2(net*Decimal('.02'));gov=Decimal('12.50')+(Decimal('100000') if item['id']=='res-apply' else 0);self.assertEqual(Decimal(t['net']),net);self.assertEqual(Decimal(t['vat']),app.r2(net*Decimal('.15')));self.assertEqual(Decimal(t['gov']),gov)
 def test_branch_baseline(self):
  s=sample();s['form'].update(legalOn='yes',branches='4-10',branchDiff='yes');s['selected']['law-oral']={'on':True,'qty':'1','custom':'','discount':'','gov':''};self.assertEqual(app.totals(s)['net'],'300.30') # V7/V8 unchanged: 0.1%, NOT 10%
 def test_discount_override(self):
  s=sample();s['form']['legalOn']='yes';s['selected']['law-oral']={'on':True,'qty':'1','custom':'270','discount':'1','gov':''};self.assertRaises(app.Err,app.enforce_discount,s,'employee');app.enforce_discount(s,'approver')
 def test_foreign_and_large_pdf(self):
  s=sample();f=s['form'];f.update(legalOn='yes',ipOn='yes',residencyOn='yes',foreignOn='yes',foreignParent='شركة اختبار',foreignManager='مدير اختبار',foreignGov1Enabled='yes',foreignGov1Rate='1200',foreignGov1Qty='1')
  for item in app.POLICY['services']:s['selected'][item['id']]={'on':True,'qty':'1','discount':'0','custom':'1000' if item['prices'][0] is None else '', 'gov':'0'}
  t,lines=app.totals(s,True);self.assertEqual(len(lines),53);self.assertTrue(Decimal(t['grand'])>Decimal('35000'));pdf=app.v9.pdf_quote(s,lines,t,'WLX-TEST-ONLY','CL-TEST','2026-12-10','2026-12-20');self.assertTrue(pdf.startswith(b'%PDF-'));Path('/tmp/wlx-full-synthetic.pdf').write_bytes(pdf)
 def test_backup_restore_cli(self):
  with tempfile.TemporaryDirectory() as tmp:
   backup=Path(tmp)/'data.enc';restore=Path(tmp)/'restored.sqlite3';env={**os.environ,'WLX_DB':str(app.DB),'WLX_ORIGIN':app.ORIGIN};subprocess.run([sys.executable,'app.py','backup',str(backup)],cwd=ROOT,env=env,check=True,capture_output=True);self.assertTrue(backup.read_bytes().startswith(b'gAAAA'));subprocess.run([sys.executable,'app.py','restore-backup',str(backup),str(restore)],cwd=ROOT,env=env,check=True,capture_output=True)
   with closing(sqlite3.connect(restore)) as c:self.assertEqual(c.execute('PRAGMA integrity_check').fetchone()[0],'ok')
 def test_crypto_tamper(self):
  ct=app.seal('confidential');self.assertEqual(app.unseal(ct),b'confidential');self.assertRaises(Exception,app.unseal,ct[:-20]+b'A'*20)
 def test_syntax(self):
  for p in (ROOT/'web').glob('*.js'):subprocess.run(['node','--check',str(p)],check=True,capture_output=True)
  with tempfile.TemporaryDirectory() as d:
   for p in (ROOT/'web').glob('*.html'):
    for i,m in enumerate(re.finditer(r'<script([^>]*)>(.*?)</script>',p.read_text(),re.S)):
     if 'application/json' in m[1] or not m[2].strip():continue
     path=Path(d)/f'{p.stem}-{i}.js';path.write_text(m[2]);subprocess.run(['node','--check',str(path)],check=True,capture_output=True)
  self.assertEqual(json.loads(re.search(r'<script[^>]*id="initialConfig"[^>]*>(.*?)</script>',(ROOT/'web/pricing.html').read_text(),re.S)[1])['services'],app.POLICY['services'])
if __name__=='__main__':unittest.main(verbosity=2)
