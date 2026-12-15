"""Strict completion regression tests; no real customer data."""
import unittest,copy
from contextlib import closing
from test_api import app,Client,PW,NEW
from test_extended import sample

def valid_legal():
 s=sample();s['form']['legalOn']='yes';s['selected']['law-oral']={'on':True,'qty':'1','custom':'','discount':'','gov':''};return s

def valid_foreign():
 s=sample();s['form'].update(foreignOn='yes',foreignParent='شركة أم',foreignManager='مدير تجريبي',foreignGov1Enabled='yes',foreignGov1Rate='1200',foreignGov1Qty='1');return s

class Completion(unittest.TestCase):
 def test_incomplete_fields(self):
  for field in ('clientName','contactName','phone','agent','clientType','size','branches','branchDiff','cases','city','activity','brief','legalOn','ipOn','residencyOn','foreignOn'):
   with self.subTest(field=field):
    s=valid_legal();s['form'][field]='';self.assertRaises(app.Err,app.totals,s)
 def test_invalid_selected_service(self):
  for key,value in [('qty',''),('qty','0'),('qty','-1'),('qty','1.5'),('qty','1000'),('custom','abc'),('custom','-1'),('custom','1,2'),('discount','101'),('discount','-5'),('gov','-1'),('gov','abc')]:
   with self.subTest(key=key,value=value):
    s=valid_legal();s['selected']['law-oral'][key]=value;self.assertRaises(app.Err,app.totals,s)
 def test_required_category_data(self):
  s=valid_legal();s['form']['ipOn']='yes';self.assertRaises(app.Err,app.totals,s)
  s=sample();self.assertRaises(app.Err,app.totals,s)
  s=sample();s['form']['residencyOn']='yes';s['selected']['res-apply']={'on':True,'qty':'1','custom':'1000','discount':'','gov':''};app.totals(s)
  for k in ('resProduct','resLocation','resDocs'):
   d=copy.deepcopy(s);d['form'][k]='';self.assertRaises(app.Err,app.totals,d)
  d=copy.deepcopy(s);d['selected']['res-apply']['custom']='';self.assertRaises(app.Err,app.totals,d)
  for k in ('foreignCountry','foreignEntity','foreignParent','foreignManager',*[f'foreignDoc{i}' for i in range(5)],'foreignGov1Enabled','foreignGov1Rate','foreignGov1Qty'):
   d=valid_foreign();d['form'][k]='';self.assertRaises(app.Err,app.totals,d)
  d=valid_foreign();d['form']['foreignGov1Qty']='0';self.assertRaises(app.Err,app.totals,d)
  app.totals(valid_foreign())
 def test_optional_and_disabled(self):
  s=valid_legal();s['form'].update(resDocs='',foreignParent='',foreignGov1Rate='bad',finalDiscount='');s['selected']['res-apply']={'on':True,'qty':'0','custom':'bad','discount':'','gov':''};self.assertEqual(app.totals(s)['net'],'300.00')
  s['form'].update(clientType='فرد',size='personal',branches='na',branchDiff='na',phone='٠٥٠١٢٣٤٥٦٧');s['selected']['law-oral']['qty']='۲';self.assertEqual(app.totals(s)['net'],'600.00')
 def test_api_draft_and_rejection(self):
  with closing(app.connect()) as c:
   for u,r in [('completion_staff','employee'),('completion_manager','approver')]:c.execute('INSERT INTO users(username,name,role,password,created) VALUES(?,?,?,?,?)',(u,u,r,app.password_hash(PW),app.now()))
  employee,manager=Client(),Client()
  for cli,u in ((employee,'completion_staff'),(manager,'completion_manager')):
   self.assertEqual(cli.login(u)[0],200);self.assertEqual(cli.change()[0],200);self.assertEqual(cli.login(u,NEW)[0],200)
  manager.enroll()
  s=valid_legal();s['form']['foreignOn']='yes';url='/api/assessments/'+s['id'];code,r,_=employee.req(url,{'snapshot':s,'revision':0});self.assertEqual(code,200,r);self.assertEqual(r['state'],'draft');rev=r['revision'];self.assertEqual(manager.req(url+'/approve',{'revision':rev,'note':''})[0],400);self.assertEqual(employee.req(url+'/issue',{'revision':rev})[0],409)
  # Simulate a legacy approved record that did not meet the newer required fields.
  with closing(app.connect()) as c:
   stored=app.unpack(c.execute('SELECT snapshot FROM assessments WHERE id=?',(s['id'],)).fetchone()[0]);c.execute("UPDATE assessments SET state='approved',approved_hash=? WHERE id=?",(app.fingerprint(stored),s['id']))
  self.assertEqual(employee.req(url+'/issue',{'revision':rev})[0],400)
if __name__=='__main__':unittest.main(verbosity=2)
