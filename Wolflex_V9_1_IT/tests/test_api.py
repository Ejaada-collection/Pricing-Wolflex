"""No third-party dependencies. Uses WSGI directly, isolated temporary database, fake client records."""
import os, sys, tempfile, io, json, uuid, unittest, base64, copy
from pathlib import Path
from contextlib import closing
from wsgiref.util import setup_testing_defaults
TMP=tempfile.TemporaryDirectory(); os.environ['WLX_DB']=str(Path(TMP.name)/'test.sqlite3');os.environ['WLX_ORIGIN']='http://127.0.0.1:8000';sys.path.insert(0,str(Path(__file__).resolve().parents[1]));import app
PW='Test-Only-Temp-2026!';NEW='Test-Only-Changed-2026!'
class Client:
 def __init__(self):self.cookie='';self.csrf=''
 def req(self,path,data=None,origin=True,csrf=True):
  env={};setup_testing_defaults(env);raw=json.dumps(data,ensure_ascii=False).encode() if data is not None else b'';env.update(PATH_INFO=path,REQUEST_METHOD='POST' if data is not None else 'GET',CONTENT_LENGTH=str(len(raw)),HTTP_COOKIE=self.cookie,**{'wsgi.input':io.BytesIO(raw)});
  if origin:env['HTTP_ORIGIN']=app.ORIGIN
  if csrf:env['HTTP_X_CSRF_TOKEN']=self.csrf
  meta=[];body=b''.join(app.app(env,lambda status,headers:meta.extend([status,dict(headers)])));code=int(meta[0].split()[0]);headers=meta[1];
  if 'Set-Cookie' in headers:self.cookie=headers['Set-Cookie'].split(';')[0]
  value=json.loads(body) if body and 'application/json' in headers.get('Content-Type','') else body
  if isinstance(value,dict) and 'csrf' in value:self.csrf=value['csrf']
  return code,value,headers
 def login(self,name,pw=PW):return self.req('/api/login',{'username':name,'password':pw})
 def change(self):return self.req('/api/password',{'old':PW,'new':NEW})
 def enroll(self):
  r=self.req('/api/mfa/setup',{'password':NEW});assert r[0]==200,r;secret=r[1]['secret'];code=app.v9.totp(secret,int(app.time.time())//30);r=self.req('/api/mfa/confirm',{'otp':code});assert r[0]==200,r;self.enrolled_code=code;return secret
class Flow(unittest.TestCase):
 def test_end_to_end(self):
  with closing(app.connect()) as c:c.execute('INSERT INTO users(username,name,role,password,created) VALUES(?,?,?,?,?)',('admin','IT Admin','admin',app.password_hash(PW),app.now()))
  admin=Client();self.assertEqual(admin.req('/pricing')[0],302);self.assertEqual(admin.login('admin')[0],200);self.assertEqual(admin.req('/api/admin/users')[0],403);self.assertEqual(admin.change()[0],200);self.assertEqual(admin.login('admin',NEW)[0],200);self.assertEqual(admin.req('/api/admin/users')[0],403);secret=admin.enroll()
  for n,r in [('staff','employee'),('manager','approver'),('other','employee')]:self.assertEqual(admin.req('/api/admin/create',{'username':n,'name':n,'role':r,'password':PW})[0],200)
  staff,manager,other=[Client() for i in range(3)]
  for cli,n in [(staff,'staff'),(manager,'manager'),(other,'other')]:self.assertEqual(cli.login(n)[0],200);self.assertEqual(cli.change()[0],200);self.assertEqual(cli.login(n,NEW)[0],200)
  manager.enroll()
  self.assertEqual(staff.req('/api/admin/users')[0],403);self.assertEqual(admin.req('/api/assessments')[0],403);self.assertEqual(staff.req('/pricing')[0],200);self.assertEqual(admin.req('/admin')[0],200)
  aid='wfx-'+str(uuid.uuid4());url='/api/assessments/'+aid
  f=dict(clientName='Test company',contactName='Test contact',phone='0501234567',agent='staff',clientType='شركة',size='small',branches='1-3',branchDiff='no',cases='none',city='Riyadh',activity='test',brief='Test legal service',legalOn='yes',ipOn='no',residencyOn='no',foreignOn='no',finalDiscount='0',counter={'packages':[],'events':[],'updates':[]},ceoApproval='approved',approvalSignature='forged')
  s={'id':aid,'fileType':'wolflex-assessment','version':8,'form':f,'policy':app.POLICY,'selected':{'law-oral':{'on':True,'qty':'1','custom':'','discount':'','gov':''}},'step':'results'}
  self.assertEqual(staff.req(url,{'snapshot':s,'revision':0},csrf=False)[0],403);self.assertEqual(staff.req(url,{'snapshot':s,'revision':0},origin=False)[0],403)
  status,res,_=staff.req(url,{'snapshot':s,'revision':0});self.assertEqual(status,200,res);self.assertEqual(res['state'],'draft');self.assertEqual(res['snapshot']['form']['ceoApproval'],'');rev=res['revision']
  self.assertEqual(other.req(url)[0],404);self.assertEqual(other.req('/api/assessments')[1],[]);self.assertEqual(staff.req(url+'/approve',{'revision':rev,'note':''})[0],403);self.assertEqual(staff.req(url+'/issue',{'revision':rev})[0],409)
  res=manager.req(url+'/approve',{'revision':rev,'note':'approved'})[1];self.assertEqual(res['state'],'approved');rev=res['revision']
  # Stale write rejected; changes invalidate prior decision
  self.assertEqual(staff.req(url,{'snapshot':s,'revision':rev-1})[0],409);s['selected']['law-oral']['qty']='2';r=staff.req(url,{'snapshot':s,'revision':rev})[1];self.assertEqual(r['state'],'draft');rev=r['revision'];self.assertEqual(staff.req(url+'/issue',{'revision':rev})[0],409)
  r=manager.req(url+'/approve',{'revision':rev,'note':'approved again'})[1];rev=r['revision'];self.assertEqual(r['state'],'approved')
  totals=app.totals(s);self.assertEqual(totals,{'net':'600.00','vat':'90.00','gov':'0.00','grand':'690.00'})
  payload={'revision':rev,'pdf':'malicious content','totals':{'grand':'1'}}
  result=staff.req(url+'/issue',payload);self.assertEqual(result[0],200,result);self.assertEqual(result[1]['totals'],totals);self.assertTrue(staff.req(url+'/issue',payload)[1]['alreadyIssued']);pdf=staff.req(url+'/pdf')[1];self.assertTrue(pdf.startswith(b'%PDF-'));self.assertEqual(other.req(url+'/pdf')[0],404)
  Path('/tmp/wlx-test-quote.pdf').write_bytes(pdf)
  self.assertEqual(staff.req('/api/notifications')[1][0]['kind'],'approve');self.assertEqual(staff.req('/api/notifications/read',{})[0],200);self.assertEqual(staff.req('/api/notifications')[1][0]['seen'],1)
  self.assertEqual(staff.req(url+'/status',{'status':'contracted','contract_ref':'A'})[0],409)
  for st in ('sent','accepted'):self.assertEqual(staff.req(url+'/status',{'status':st,'contract_ref':'A-123'})[0],200)
  self.assertEqual(staff.req(url+'/status',{'status':'contracted','contract_ref':'A-123'})[0],403);self.assertEqual(manager.req(url+'/status',{'status':'contracted','contract_ref':'A-123'})[0],200)
  self.assertEqual(manager.req('/api/dashboard')[1]['conversion'],100.0);self.assertEqual(staff.req('/api/dashboard')[0],403);self.assertEqual(admin.req('/api/dashboard')[0],403)
  duplicate=copy.deepcopy(s);duplicate['id']='wfx-'+str(uuid.uuid4());duplicate['form']['phone']='+966501234567';result2=staff.req('/api/assessments/'+duplicate['id'],{'snapshot':duplicate,'revision':0});self.assertEqual(result2[0],200,result2);self.assertEqual(result2[1]['client_id'],staff.req(url)[1]['client_id'])
  duplicate['form']['finalDiscount']='11';self.assertEqual(staff.req('/api/assessments/'+duplicate['id'],{'snapshot':duplicate,'revision':1})[0],400)
  duplicate['form']['finalDiscount']='6';duplicate['selected']['law-oral']['discount']='6';self.assertEqual(staff.req('/api/assessments/'+duplicate['id'],{'snapshot':duplicate,'revision':1})[0],400)
  with closing(app.connect()) as c:
   self.assertTrue(c.execute('SELECT snapshot FROM assessments WHERE id=?',(aid,)).fetchone()[0].startswith(b'gAAAA'));self.assertTrue(c.execute('SELECT pdf FROM quotes WHERE id=?',(aid,)).fetchone()[0].startswith(b'gAAAA'))
  r=staff.req(url)[1];self.assertEqual(r['state'],'issued');rev=r['revision'];s2=copy.deepcopy(s);s2['form']['clientName']='change';self.assertEqual(staff.req(url,{'snapshot':s2,'revision':rev})[0],409)
  s['form']['counter']['packages']=[{'id':'pkg1','serviceId':'law-oral','name':'Test package','quota':1,'warnAt':1,'source':'test','createdAt':app.now()}];s['form']['counter']['events']=[{'id':'event1','packageId':'pkg1','provider':'staff','date':'2026-12-10','time':'10:00','voidAt':None,'voidReason':''}];r=staff.req(url,{'snapshot':s,'revision':rev})[1];self.assertEqual(r['state'],'issued');rev=r['revision'];s['form']['counter']['events']=[];self.assertEqual(staff.req(url,{'snapshot':s,'revision':rev})[0],409)
  t=staff.req('/api/tickets',{'subject':'Test issue','description':'Test technical request'})[1]['id'];self.assertEqual(admin.req('/api/tickets/update',{'id':t,'status':'closed','reply':'Resolved'})[0],200);self.assertEqual(staff.req('/api/tickets')[1][0]['status'],'closed');self.assertEqual(other.req('/api/tickets')[1],[])
  uid=next(x['id'] for x in admin.req('/api/admin/users')[1] if x['username']=='staff');self.assertEqual(admin.req('/api/admin/revoke',{'id':uid})[0],200);self.assertEqual(staff.req('/api/me')[0],401);self.assertEqual(admin.req('/api/admin/health')[1]['quotes'],1)
  self.assertTrue(any(x['action']=='quote.issued' for x in admin.req('/api/admin/audit')[1]));self.assertEqual(admin.req('/api/admin/toggle',{'id':uid})[0],200);self.assertEqual(staff.login('staff',NEW)[0],401)
  self.assertEqual(admin.req('/api/logout',{})[0],200);self.assertEqual(admin.login('admin',NEW)[0],401);self.assertEqual(admin.req('/api/login',{'username':'admin','password':NEW,'otp':admin.enrolled_code})[0],401)
  print('PASS: MFA enrollment and replay rejection, encryption, discount caps, deduplication, notifications, dashboard, quote lifecycle, authentication, forced password change, admin, isolation, CSRF, approval, revisions, server totals, one-time PDF issuance, history, support, session revoke.')
if __name__=='__main__':unittest.main(verbosity=2)
