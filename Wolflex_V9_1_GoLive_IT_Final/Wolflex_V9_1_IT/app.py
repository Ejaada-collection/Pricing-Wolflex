"""Wolflex V9 WSGI application. Local development: python app.py serve."""
import v9
from datetime import timedelta
import os, sys, json, re, secrets, hashlib, hmac, time, getpass, traceback, base64, math
import psycopg
from psycopg.rows import dict_row
from pathlib import Path
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from contextlib import closing
from http.cookies import SimpleCookie
from wsgiref.simple_server import make_server
import psycopg
from psycopg.rows import dict_row
os.umask(0o077)
ROOT = Path(__file__).resolve().parent
DATABASE_URL = os.getenv('DATABASE_URL')
if not DATABASE_URL:
    raise RuntimeError('DATABASE_URL environment variable is required')
ORIGIN = os.getenv(
    'WLX_ORIGIN',
    'http://127.0.0.1:8000'
).rstrip('/')
SECURE=ORIGIN.startswith('https://')
POLICY=json.loads((ROOT/'policy.json').read_text())
CRYPT,KEY=v9.key_for(DB,SECURE)
DISCOUNT_LIMITS={"employee":Decimal(os.getenv("WLX_EMPLOYEE_DISCOUNT","10")),"approver":Decimal(os.getenv("WLX_APPROVER_DISCOUNT","30"))}
VALID_DAYS=int(os.getenv("WLX_VALID_DAYS","10"))
if not 1<=VALID_DAYS<=365 or not 0<=DISCOUNT_LIMITS["employee"]<=DISCOUNT_LIMITS["approver"]<=100:raise RuntimeError("Invalid pricing settings")
ROLES={'employee','approver','admin'}
MAX_BODY=25*1024*1024
# Hash the original inline scripts; script execution is not permitted for arbitrary injected code.
INLINE_HASHES=' '.join("'sha256-"+base64.b64encode(hashlib.sha256(m.encode()).digest()).decode()+"'" for f in (ROOT/'web').glob('*.html') for m in re.findall(r'<script(?:\s[^>]*)?>(.*?)</script>',f.read_text(),re.S) if m.strip())
class Err(Exception):
 def __init__(self,code,msg): self.code,self.msg=code,msg

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def enc(x): return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':'))
def seal(x):return CRYPT.encrypt(x.encode() if isinstance(x,str) else x)
def unseal(x):
 if x=='':return b''
 if not isinstance(x,bytes) or not x.startswith(b'gAAAA'):raise RuntimeError('Unexpected plaintext in encrypted field')
 return CRYPT.decrypt(x)
def unpack(x):return json.loads(unseal(x))
def digest(x): return hashlib.sha256(x.encode()).hexdigest()
def connect():
    if not DATABASE_URL:
        raise RuntimeError('DATABASE_URL is not configured')
    return psycopg.connect(
        DATABASE_URL,
        autocommit=True,
        row_factory=dict_row
    )
def init():
 with closing(connect()) as c:
  c.execute('PRAGMA journal_mode=WAL');c.execute('PRAGMA secure_delete=ON')
  c.executescript('''
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('employee','approver','admin')), password TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, must_change INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), csrf TEXT NOT NULL, created INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS attempts(username TEXT PRIMARY KEY, count INTEGER NOT NULL, until INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS assessments(id TEXT PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id), revision INTEGER NOT NULL, snapshot TEXT NOT NULL, state TEXT NOT NULL, approved_hash TEXT, approved_by INTEGER REFERENCES users(id), approved_at TEXT, approval_note TEXT, updated TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS quotes(id TEXT PRIMARY KEY REFERENCES assessments(id), owner INTEGER NOT NULL REFERENCES users(id), issuer INTEGER NOT NULL REFERENCES users(id), snapshot TEXT NOT NULL, totals TEXT NOT NULL, pdf BLOB NOT NULL, pdf_hash TEXT NOT NULL, issued TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor INTEGER REFERENCES users(id), action TEXT NOT NULL, target TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id), subject TEXT NOT NULL, description TEXT NOT NULL, status TEXT NOT NULL, reply TEXT NOT NULL DEFAULT '', created TEXT NOT NULL, updated TEXT NOT NULL);
''')
  for table,cols in {'users':{'mfa_secret':'BLOB','mfa_pending':'BLOB','mfa_last':'INTEGER NOT NULL DEFAULT -1'},'assessments':{'client_id':'TEXT'},'quotes':{'reference':'TEXT','client_id':'TEXT','expires':'TEXT','status':"TEXT NOT NULL DEFAULT 'issued'",'contract_ref':'BLOB','status_at':'TEXT'}}.items():
   present={r['name'] for r in c.execute('PRAGMA table_info('+table+')')}
   for k,v in cols.items():
    if k not in present:c.execute('ALTER TABLE '+table+' ADD COLUMN '+k+' '+v)
  c.executescript("""CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY, identity TEXT UNIQUE NOT NULL, created TEXT NOT NULL); CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id), assessment TEXT NOT NULL, kind TEXT NOT NULL, created TEXT NOT NULL, seen INTEGER NOT NULL DEFAULT 0); CREATE UNIQUE INDEX IF NOT EXISTS quote_reference_unique ON quotes(reference);""")
  c.execute('CREATE TABLE IF NOT EXISTS system_meta(key TEXT PRIMARY KEY,value BLOB NOT NULL)')
  marker=c.execute("SELECT value FROM system_meta WHERE key='key_check'").fetchone()
  if marker and CRYPT.decrypt(marker['value'])!=b'WLX-V9':raise RuntimeError('Invalid encryption key')
  if not marker:
   c.execute("INSERT INTO system_meta VALUES('key_check',?)",(seal('WLX-V9'),));c.execute('DELETE FROM sessions')
  # Migrate legacy sensitive values while offline; never re-encrypt ciphertext.
  c.execute('BEGIN IMMEDIATE');migrated=False
  try:
   for table,cols in [('assessments',('snapshot','approval_note')),('quotes',('snapshot','totals','pdf')),('tickets',('subject','description','reply'))]:
    for row in c.execute('SELECT rowid AS rid,* FROM '+table).fetchall():
     for col in cols:
      val=row[col]
      if val is not None and not (isinstance(val,bytes) and val.startswith(b'gAAAA')):c.execute('UPDATE '+table+' SET '+col+'=? WHERE rowid=?',(seal(val),row['rid']));migrated=True
   for a in c.execute('SELECT * FROM assessments WHERE client_id IS NULL').fetchall():
    cid=link_client(c,unpack(a['snapshot']),a)
    if cid:c.execute('UPDATE assessments SET client_id=? WHERE id=?',(cid,a['id']))
   for q in c.execute('SELECT q.*,a.client_id AS assessment_client FROM quotes q JOIN assessments a ON a.id=q.id WHERE q.reference IS NULL').fetchall():
    day=datetime.fromisoformat(q['issued']).astimezone(v9.ZoneInfo('Asia/Riyadh')).date();ref='WLX-LEGACY-'+q['id'][4:];c.execute('UPDATE quotes SET reference=?,client_id=?,expires=?,status_at=? WHERE id=?',(ref,q['assessment_client'],str(day+timedelta(days=VALID_DAYS)),q['issued'],q['id']))
   c.commit()
  except Exception:c.rollback();raise
  if migrated:c.execute('PRAGMA wal_checkpoint(TRUNCATE)');c.execute('VACUUM');c.execute('PRAGMA wal_checkpoint(TRUNCATE)')
  os.chmod(DB,0o600)

def audit(c,actor,action,target): c.execute('INSERT INTO audit(actor,action,target,created) VALUES(?,?,?,?)',(actor,action,str(target),now()))
def password_hash(p):
 salt=secrets.token_bytes(16); return salt.hex()+':'+hashlib.scrypt(p.encode(),salt=salt,n=16384,r=8,p=1,dklen=32).hex()
def verify(p,stored):
 try:
  salt,expected=stored.split(':'); actual=hashlib.scrypt(p.encode(),salt=bytes.fromhex(salt),n=16384,r=8,p=1,dklen=32).hex(); return hmac.compare_digest(actual,expected)
 except Exception:return False
DUMMY=password_hash(secrets.token_hex(20))
def raw_password(d,k):
 p=d.get(k);
 if not isinstance(p,str) or not 1<=len(p)<=128:raise Err(400,'كلمة المرور غير صالحة.')
 return p
def valid_pass(p):
 if not isinstance(p,str) or not 12<=len(p)<=128: raise Err(400,'كلمة المرور من 12 إلى 128 حرفاً على الأقل.')
def valid_user(u):
 if not isinstance(u,str) or not re.fullmatch(r'[a-z0-9._-]{3,40}',u): raise Err(400,'اسم المستخدم: 3–40 حرفاً إنجليزياً صغيراً أو رقم أو . _ -')
def obj(x):
 if not isinstance(x,dict): raise Err(400,'بيانات غير صالحة.')
 return x
def field(d,k,maxlen=500,required=True):
 v=d.get(k,'');
 if not isinstance(v,str) or len(v)>maxlen or (required and not v.strip()):raise Err(400,'حقل غير صالح: '+k)
 return v.strip()
def public_user(u):return {**{k:u[k] for k in ('id','username','name','role','active','must_change')},"mfa_required":u["role"] in ("admin","approver") and not u["mfa_secret"]}
def get_cookie(e):
 try:
  jar=SimpleCookie(e.get('HTTP_COOKIE','')); return jar['wlx_session'].value if 'wlx_session' in jar else ''
 except Exception:return ''
def cookie(v='',delete=False):return 'wlx_session='+v+'; Path=/; HttpOnly; SameSite=Strict'+('; Secure' if SECURE else '')+('; Max-Age=0' if delete else '')
def auth(c,e):
 token=get_cookie(e); t=int(time.time());
 if not token:return None
 row=c.execute('SELECT u.*,s.csrf,s.created AS session_created,s.last_seen FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?',(digest(token),)).fetchone()
 if not row or not row['active'] or t-row['last_seen']>1800 or t-row['session_created']>28800:
  c.execute('DELETE FROM sessions WHERE token=?',(digest(token),));return None
 if t-row['last_seen']>=60:c.execute('UPDATE sessions SET last_seen=? WHERE token=?',(t,digest(token)))
 return row

def must(u,*roles):
 if not u:raise Err(401,'سجل الدخول أولاً.')
 if u['must_change']:raise Err(403,'غيّر كلمة المرور المؤقتة أولاً.')
 if u['role'] in ('admin','approver') and not u['mfa_secret']:raise Err(403,'فعّل التحقق الثنائي أولاً.')
 if roles and u['role'] not in roles:raise Err(403,'لا تملك الصلاحية المطلوبة.')
def snapcheck(s,aid):
 s=obj(s);f=obj(s.get('form'));sel=obj(s.get('selected'))
 if s.get('id')!=aid or not re.fullmatch(r'wfx-[0-9a-f-]{36}',aid):raise Err(400,'معرّف التقييم غير صالح.')
 if s.get('policy')!=POLICY:raise Err(400,'قائمة الأسعار لا تطابق النسخة المركزية.')
 if len(enc(s))>1000000:raise Err(400,'حجم التقييم كبير.')
 for k,v in f.items():
  if k not in ('counter','approvalSignature') and (not isinstance(v,str) or len(v)>12000):raise Err(400,'حقل تقييم غير صالح.')
 known={x['id'] for x in POLICY['services']}
 for k,v in sel.items():
  if k not in known or not isinstance(v,dict) or type(v.get('on')) is not bool:raise Err(400,'خدمة غير صالحة.')
  for p in ('qty','custom','discount','gov'):
   if not isinstance(v.get(p,''),(str,int,float)) or isinstance(v.get(p,''),bool):raise Err(400,'قيمة تسعير غير صالحة.')
 validate_counter(f.get('counter',{}));return s

def validate_counter(c):
 c=obj(c);pk=c.get('packages',[]);ev=c.get('events',[]);up=c.get('updates',[])
 if not all(isinstance(x,list) for x in (pk,ev,up)) or sum(map(len,(pk,ev,up)))>10000:raise Err(400,'سجل الخدمات غير صالح.')
 ids={};counts={}; seen=set()
 for p in pk:
  p=obj(p);i=field(p,'id',100);q=p.get('quota');w=p.get('warnAt');field(p,'name',500)
  if i in ids or type(q) is not int or not 1<=q<=100000 or type(w) is not int or not 1<=w<=q:raise Err(400,'رصيد باقة غير صالح.')
  ids[i]=q;counts[i]=0
 for e in ev:
  e=obj(e);i=field(e,'id',100);p=e.get('packageId');field(e,'provider',500)
  if i in seen or p not in ids:raise Err(400,'حركة خدمة غير صالحة.')
  seen.add(i)
  if not e.get('voidAt'):counts[p]+=1
  elif not str(e.get('voidReason','')).strip():raise Err(400,'سبب الإلغاء مطلوب.')
 if any(counts[i]>ids[i] for i in ids):raise Err(400,'الرصيد غير كافٍ.')

def check_ledger_history(old,new):
 old_events={e['id']:e for e in old.get('events',[])};new_events={e['id']:e for e in new.get('events',[])}
 for i,e in old_events.items():
  v=new_events.get(i)
  if not v or any(v.get(k)!=value for k,value in e.items() if k not in ('voidAt','voidReason')):raise Err(409,'لا يمكن حذف أو تغيير حركة خدمة سابقة.')
  if e.get('voidAt') and v!=e:raise Err(409,'لا يمكن تعديل حركة ملغاة.')
 old_p={p['id']:p for p in old.get('packages',[])};new_p={p['id']:p for p in new.get('packages',[])}
 for i,p in old_p.items():
  if any(e.get('packageId')==i for e in old_events.values()):
   q=new_p.get(i)
   if not q or q['quota']<p['quota'] or any(q.get(k)!=p.get(k) for k in ('id','serviceId','name','createdAt','source')):raise Err(409,'لا يمكن حذف أو تخفيض باقة لها حركات.')
 for v in old.get('updates',[]):
  if v not in new.get('updates',[]) and v.get('packageId') in new_p:raise Err(409,'لا يمكن تغيير سجل التجديد السابق.')
def fingerprint(s):
 f={k:v for k,v in s['form'].items() if k not in {'counter','ceoApproval','approvalAuthority','approvalDate','approvalNote','approvalSignature'}}
 sel={k:v for k,v in s['selected'].items() if v.get('on') and f.get(next((p['category'] for p in POLICY['services'] if p['id']==k),'')+'On')=='yes'}
 return digest(enc({'form':f,'selected':sel,'policy':s['policy']}))
def money_num(v):
 try:
  x=Decimal(str(v).translate(str.maketrans('٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹٫٬','01234567890123456789.,')).replace(',','').replace('،','').replace(' ','')) if str(v).strip() else Decimal(0)
  if not x.is_finite() or abs(x)>Decimal('1000000000'):raise ValueError()
  return x
 except Exception:raise Err(400,'قيمة مالية غير صالحة.')
def r2(x):return x.quantize(Decimal('.01'),rounding=ROUND_HALF_UP)
def clamp(v,low=0,high=100):return min(Decimal(high),max(Decimal(low),money_num(v)))
def validate_completion(s):
 """Strict final-stage checks; incomplete drafts may still be saved."""
 f=s['form'];sel=s['selected'];errors=[]
 def field(k,label,allowed=None):
  v=f.get(k,'')
  if not isinstance(v,str) or not v.strip() or (allowed is not None and v not in allowed):errors.append(label)
 def numeric(v,label,minimum=0,maximum=1000000000,integer=False,optional=False):
  raw=str(v).strip().translate(str.maketrans('٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹٫٬','01234567890123456789.,'))
  if not raw and optional:return
  if not re.fullmatch(r'(?:[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+)(?:\.[0-9]+)?',raw):errors.append(label);return
  n=Decimal(raw.replace(',',''))
  if not minimum<=n<=maximum or (integer and n!=n.to_integral_value()):errors.append(label)
 individual=f.get('clientType')=='فرد'
 for k,label in [('clientName','اسم العميل'),('contactName','مسؤول التواصل'),('phone','رقم التواصل'),('agent','الموظف'),('city','المدينة'),('activity','النشاط'),('brief','شرح الطلب')]:field(k,label)
 phone=f.get('phone','').strip()
 if not re.fullmatch(r'[+0-9٠-٩۰-۹ ()-]+',phone) or not 8<=len(v9.normalize_phone(phone))<=15:errors.append('رقم التواصل غير صالح')
 if len(f.get('brief','').strip())<8:errors.append('شرح الطلب: 8 أحرف على الأقل')
 field('clientType','نوع العميل',('فرد','مؤسسة','شركة','مجموعة شركات'))
 field('size','حجم العميل',('personal',) if individual else ('small','medium','large'))
 field('branches','عدد الفروع',('na',) if individual else ('1-3','4-10','10+'))
 field('branchDiff','اختلاف المستندات',('na',) if individual else ('yes','no'))
 field('cases','حالة القضايا',('none','closed','active','both'))
 tier={'medium':1,'large':2}.get(f.get('size'),0)
 cats={'legal':'الخدمات القانونية','ip':'الملكية الفكرية','residency':'الإقامة المميزة','foreign':'تأسيس الشركات الأجنبية'}
 for cat,label in cats.items():
  field(cat+'On','حدد نعم أو لا: '+label,('yes','no'))
  if f.get(cat+'On')!='yes':continue
  if cat!='foreign':
   chosen=[p for p in POLICY['services'] if p['category']==cat and sel.get(p['id'],{}).get('on')]
   if not chosen:errors.append('اختر خدمة واحدة على الأقل: '+label)
   for p in chosen:
    x=sel[p['id']];name=p['name'];custom=x.get('custom','')
    numeric(x.get('qty',''),name+' — العدد',1,999,True)
    if str(custom).strip() or p['prices'][tier] is None:numeric(custom,name+' — سعر الوحدة')
    numeric(x.get('discount',''),name+' — الخصم',0,100,optional=True)
    numeric(x.get('gov',''),name+' — الرسوم',optional=True)
  if cat=='residency':
   field('resProduct','منتج الإقامة المميزة',POLICY['government']);field('resLocation','مكان إقامة المتقدم',('داخل السعودية','خارج السعودية'));field('resDocs','حالة مستندات الإقامة',('مكتملة','تحتاج استكمال','غير متوفرة حالياً'));numeric(f.get('family',''),'أفراد الأسرة',integer=True,optional=True)
  if cat=='foreign':
   field('foreignCountry','بلد المستثمر');field('foreignEntity','الشكل القانوني',('شركة ذات مسؤولية محدودة','شركة مساهمة / مساهمة مبسطة','فرع شركة أجنبية','شكل آخر يحتاج دراسة'));field('foreignParent','الشركة الأم');field('foreignManager','المدير العام المقترح')
   detail=json.loads((ROOT/'foreign_details.json').read_text())
   for i,_ in enumerate(detail['FOREIGN_DOCS']):field('foreignDoc'+str(i),'حالة المستند '+str(i+1),('متوفر','قيد التجهيز','غير متوفر'))
   for i,item in enumerate(detail['FOREIGN_GOV']):
    k='foreignGov'+str(i);name=item['label'];field(k+'Enabled',name+' — تطبيق الرسوم',('yes','no'))
    if f.get(k+'Enabled')=='yes':numeric(f.get(k+'Rate',''),name+' — رسوم الوحدة');numeric(f.get(k+'Qty',''),name+' — العدد',1,1000000000,True)
 if not any(f.get(cat+'On')=='yes' for cat in cats):errors.append('اختر خدمة واحدة على الأقل')
 numeric(f.get('finalDiscount',''),'الخصم العام',0,100,optional=True)
 if errors:raise Err(400,'أكمل متطلبات العرض: '+ '؛ '.join(dict.fromkeys(errors)))

def totals(s,with_rows=False):
 validate_completion(s)
 rows=[]
 f=s['form'];sel=s['selected'];needed=['clientName','contactName','phone','agent','clientType','size','branches','branchDiff','cases','city','activity','brief']
 if any(not str(f.get(k,'')).strip() for k in needed) or not 8<=len(v9.normalize_phone(f['phone']))<=15 or len(f['brief'].strip())<8:raise Err(400,'أكمل جميع بيانات العميل الإلزامية.')
 if f['size'] not in ('small','medium','large','personal'):raise Err(400,'حجم العميل غير صالح.')
 tier={'medium':1,'large':2}.get(f['size'],0); groups={}; enabled=False
 for cat in ('legal','ip','residency','foreign'):
  n=Decimal(0);g=Decimal(0);count=0
  if f.get(cat+'On')=='yes':
   enabled=True
   if cat=='foreign':
    if not f.get('foreignCountry') or not f.get('foreignEntity'):raise Err(400,'حدد بلد المستثمر والشكل القانوني.')
    n=money_num(POLICY['foreignPrice']);count=1
    for i in range(9):
     if f.get(f'foreignGov{i}Enabled')=='yes':g+=r2(max(Decimal(0),money_num(f.get(f'foreignGov{i}Rate','0')))*max(0,int(money_num(f.get(f'foreignGov{i}Qty','0')))))
    rows.append(dict(cat=cat,name='باقة تأسيس شركة أجنبية',qty=1,unit=n,discount=0,net=n,gov=g))
   else:
    for p in POLICY['services']:
     x=sel.get(p['id'],{})
     if p['category']!=cat or not x.get('on'):continue
     count+=1;custom=str(x.get('custom','')).strip();unit=max(Decimal(0),money_num(custom)) if custom else p['prices'][tier]
     if unit is None:raise Err(400,'خدمة تنتظر التسعير: '+p['name'])
     q=max(1,int(money_num(x.get('qty','1')))); b=money_num(POLICY['branches'].get(f['branches'],0))/100 if cat=='legal' and f['branchDiff']=='yes' else Decimal(0)
     ln=r2(Decimal(str(unit))*q*(1+b)*(1-clamp(x.get('discount',''))/100));n+=ln;lg=r2(max(Decimal(0),money_num(x.get('gov',''))));g+=lg
     if p['id']=='res-apply':
      product=f.get('resProduct','');
      if product not in POLICY['government']:raise Err(400,'حدد منتج الإقامة المميزة.')
      lg+=money_num(POLICY['government'][product]);g+=money_num(POLICY['government'][product])
     rows.append(dict(cat=cat,name=p['name'],qty=q,unit=unit,discount=clamp(x.get('discount','')),net=ln,gov=lg))
   if not count:raise Err(400,'اختر خدمات في كل قسم مفعّل.')
  net=n-r2(n*clamp(f.get('finalDiscount','0'))/100);vat=r2(net*money_num(POLICY['vat']));groups[cat]=(net,vat,g)
 if not enabled:raise Err(400,'لم يتم تحديد أي خدمة.')
 net,vat,gov=(sum(x[i] for x in groups.values()) for i in range(3));result={'net':str(r2(net)),'vat':str(r2(vat)),'gov':str(r2(gov)),'grand':str(r2(net+vat+gov))};return (result,rows) if with_rows else result

def access(c,u,aid):
 row=c.execute('SELECT a.*,u.name AS approver FROM assessments a LEFT JOIN users u ON u.id=a.approved_by WHERE a.id=?',(aid,)).fetchone()
 if row and u['role']!='approver' and row['owner']!=u['id']:raise Err(404,'السجل غير متوفر.')
 return row
def record(row):
 s=unpack(row['snapshot']);f=s['form']; f.update(ceoApproval='approved' if row['state'] in ('approved','issued') else 'rework' if row['state']=='rework' else '',approvalAuthority=row['approver'] or '',approvalDate=(row['approved_at'] or '')[:10],approvalNote=unseal(row['approval_note']).decode() if row['approval_note'] else '',approvalSignature='')
 return {'snapshot':s,'revision':row['revision'],'state':row['state'],'updated':row['updated'],'owner':row['owner'],'client_id':row['client_id']}
def persist(c,u,aid,d):
 s=snapcheck(d.get('snapshot'),aid);row=access(c,u,aid);rev=d.get('revision',0)
 if type(rev) is not int or rev!=(row['revision'] if row else 0):raise Err(409,'السجل تغير من جلسة ثانية. افتحه من جديد قبل التعديل.')
 # Never trust approval fields submitted by client. Owner/creator is taken from session.
 if not row:s['form']['agent']=u['name']
 elif s['form'].get('agent')!=unpack(row['snapshot'])['form'].get('agent'):raise Err(400,'اسم الموظف لا يمكن تعديله.')
 if row:
  old_counter=unpack(row['snapshot'])['form'].get('counter',{});new_counter=s['form'].get('counter',{})
  check_ledger_history(old_counter,new_counter)
  if enc(old_counter)!=enc(new_counter):audit(c,u['id'],'ledger.updated',aid)
 for k in ('ceoApproval','approvalAuthority','approvalDate','approvalNote','approvalSignature'):s['form'][k]=''
 enforce_discount(s,u['role'] if not row or row['state']!='issued' else 'approver',old=unpack(row['snapshot']) if row else None)
 client_id=link_client(c,s,row)
 fp=fingerprint(s); state='draft'; approved_hash=by=at=note=None
 if row:
  if row['state']=='issued' and fp!=row['approved_hash']:raise Err(409,'العرض الصادر ثابت؛ افتح نموذجاً جديداً للتسعيرة الجديدة.')
  if row['approved_hash']==fp or row['state']=='rework' and fingerprint(unpack(row['snapshot']))==fp:
   state,approved_hash,by,at,note=[row[k] for k in ('state','approved_hash','approved_by','approved_at','approval_note')]
  c.execute('UPDATE assessments SET revision=?,snapshot=?,client_id=?,state=?,approved_hash=?,approved_by=?,approved_at=?,approval_note=?,updated=? WHERE id=?',(rev+1,seal(enc(s)),client_id,state,approved_hash,by,at,note,now(),aid));audit(c,u['id'],'assessment.saved',aid+' rev '+str(rev+1))
 else:c.execute('INSERT INTO assessments(id,owner,revision,snapshot,state,updated,client_id) VALUES(?,?,?,?,?,?,?)',(aid,u['id'],1,seal(enc(s)),'draft',now(),client_id));audit(c,u['id'],'assessment.created',aid)
 return access(c,u,aid)

def enforce_discount(s,role,old=None):
 # Identical pricing can be saved by the original employee after a manager adjustment.
 if old and fingerprint(old)==fingerprint(s):return
 f=s['form'];limit=DISCOUNT_LIMITS.get(role,Decimal(0));general=money_num(f.get('finalDiscount','0'))
 if not 0<=general<=limit:raise Err(400,'الخصم العام يتجاوز صلاحيتك: '+str(limit)+'%')
 tier={'medium':1,'large':2}.get(f.get('size'),0)
 for p in POLICY['services']:
  x=s['selected'].get(p['id'],{})
  if not x.get('on') or f.get(p['category']+'On')!='yes':continue
  discount=money_num(x.get('discount',''));custom=x.get('custom','');base=p['prices'][tier]
  if not 0<=discount<=limit:raise Err(400,'خصم الخدمة يتجاوز صلاحيتك: '+p['name'])
  factor=(1-discount/100)*(1-general/100)
  if str(custom).strip():
   unit=money_num(custom)
   if unit<0:raise Err(400,'السعر لا يمكن أن يكون سالباً.')
   if base is not None and base>0:factor*=min(Decimal(1),unit/Decimal(str(base)))
  if (1-factor)*100>limit:raise Err(400,'الخصم الفعلي المجمع يتجاوز صلاحيتك: '+p['name'])

def link_client(c,s,row):
 f=s['form'];phone=v9.normalize_phone(f.get('phone',''));name=v9.normalize_name(f.get('clientName',''))
 if not name or not 8<=len(phone)<=15:return None
 ident=hmac.new(KEY,(name+'|'+phone).encode(),hashlib.sha256).hexdigest()
 found=c.execute('SELECT id FROM clients WHERE identity=?',(ident,)).fetchone()
 if found:return found['id']
 cid='CL-'+secrets.token_hex(6).upper();c.execute('INSERT INTO clients VALUES(?,?,?)',(cid,ident,now()));return cid

def notify(c,owner,aid,kind):c.execute('INSERT INTO notifications(owner,assessment,kind,created) VALUES(?,?,?,?)',(owner,aid,kind,now()))
def quote_status(q):return 'expired' if q['status'] in ('issued','sent') and q['expires'] and q['expires']<str(v9.local_day()) else q['status']
def quote_public(q):return {'id':q['id'],'reference':q['reference'] or q['id'],'client_id':q['client_id'],'expires':q['expires'],'status':quote_status(q),'issued':q['issued'],'contract_ref':unseal(q['contract_ref']).decode() if q['contract_ref'] else '', 'totals':unpack(q['totals'])}

def response(start,status,body=b'',ctype='application/json; charset=utf-8',headers=()):
 if isinstance(body,(dict,list)):body=enc(body).encode()
 if isinstance(body,str):body=body.encode()
 names={200:'OK',201:'Created',302:'Found',400:'Bad Request',401:'Unauthorized',403:'Forbidden',404:'Not Found',409:'Conflict',413:'Payload Too Large',429:'Too Many Requests',500:'Internal Server Error'}
 hs=[('Content-Type',ctype),('Content-Length',str(len(body))),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('X-Frame-Options','DENY'),('Referrer-Policy','no-referrer'),('Permissions-Policy','camera=(), microphone=(), geolocation=()'),('Content-Security-Policy',"default-src 'self'; script-src 'self' "+INLINE_HASHES+"; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")]+list(headers)
 if SECURE:hs.append(('Strict-Transport-Security','max-age=31536000'))
 start(f'{status} {names.get(status,"Error")}',hs);return [body]

def app(e,start):
 p=e.get('PATH_INFO','/');m=e['REQUEST_METHOD']; c=connect()
 try:
  u=auth(c,e);d={}
  if m=='POST':
   if e.get('HTTP_ORIGIN')!=ORIGIN:raise Err(403,'طلب من مصدر غير مسموح.')
   if p!='/api/login' and (not u or not hmac.compare_digest(e.get('HTTP_X_CSRF_TOKEN',''),u['csrf'])):raise Err(403,'الجلسة أو رمز الحماية غير صالح.')
   n=int(e.get('CONTENT_LENGTH') or 0)
   if not 0<n<=MAX_BODY:raise Err(413,'حجم الطلب غير صالح.')
   try:d=obj(json.loads(e['wsgi.input'].read(n)))
   except (ValueError,UnicodeError):raise Err(400,'صيغة الطلب غير صالحة.')
   c.execute('BEGIN IMMEDIATE')
  elif m!='GET':raise Err(404,'المسار غير موجود.')
  def ok(v,headers=()):
   if c.in_transaction:c.commit()
   return response(start,200,v,headers=headers)
  def redirect(url):return response(start,302,b'',headers=[('Location',url)])
  if p=='/api/login' and m=='POST':
   username=field(d,'username',40).lower();pw=raw_password(d,'password');t=int(time.time());a=c.execute('SELECT * FROM attempts WHERE username=%s',(username,)).fetchone()
   if a and a['until']>t and a['count']>=5:raise Err(429,'محاولات كثيرة. أعد المحاولة بعد 15 دقيقة.')
   row=c.execute('SELECT * FROM users WHERE username=%s',(username,)).fetchone(); valid=verify(pw,row['password'] if row else DUMMY)
   if not row or not valid or not row['active']:
    count=(a['count'] if a and a['until']>t else 0)+1;c.execute('INSERT OR REPLACE INTO attempts VALUES(?,?,?)',(username,count,t+900));audit(c,row['id'] if row else None,'login.failed',username);c.commit();raise Err(401,'اسم المستخدم أو كلمة المرور غير صحيحة.')
   if row['mfa_secret'] and row['role'] in ('admin','approver'):
    step=v9.match_totp(unseal(row['mfa_secret']).decode(),d.get('otp'),row['mfa_last'])
    if step is None:
     if not d.get('otp'):raise Err(401,'أدخل رمز التحقق من تطبيق المصادقة.')
     count=(a['count'] if a and a['until']>t else 0)+1;c.execute('INSERT OR REPLACE INTO attempts VALUES(?,?,?)',(username,count,t+900));audit(c,row['id'],'mfa.failed',username);c.commit();raise Err(401,'رمز التحقق غير صحيح أو سبق استخدامه.')
    c.execute('UPDATE users SET mfa_last=? WHERE id=?',(step,row['id']))
   c.execute('DELETE FROM attempts WHERE username=%s',(username,));c.execute('DELETE FROM sessions WHERE last_seen<? OR created<?',(t-1800,t-28800));token=secrets.token_urlsafe(32);csrf=secrets.token_urlsafe(32);c.execute('INSERT INTO sessions VALUES(?,?,?,?,?)',(digest(token),row['id'],csrf,t,t));audit(c,row['id'],'login',row['username']);return ok({'user':public_user(row),'csrf':csrf},[('Set-Cookie',cookie(token))])
  if p=='/api/me' and m=='GET':
   if not u:raise Err(401,'سجل الدخول أولاً.')
   return ok({'user':public_user(u),'csrf':u['csrf']})
  if p=='/api/logout' and m=='POST':
   c.execute('DELETE FROM sessions WHERE token=?',(digest(get_cookie(e)),));audit(c,u['id'],'logout','session');return ok({'ok':True},[('Set-Cookie',cookie(delete=True))])
  if p=='/api/password' and m=='POST':
   if not verify(raw_password(d,'old'),u['password']):raise Err(400,'كلمة المرور الحالية غير صحيحة.')
   new=d.get('new');valid_pass(new)
   if verify(new,u['password']):raise Err(400,'اختر كلمة مرور مختلفة.')
   c.execute('UPDATE users SET password=?,must_change=0 WHERE id=?',(password_hash(new),u['id']));c.execute('DELETE FROM sessions WHERE user_id=?',(u['id'],));audit(c,u['id'],'password.changed',u['id']);return ok({'ok':True},[('Set-Cookie',cookie(delete=True))])
  if p in ('/api/mfa/setup','/api/mfa/confirm') and m=='POST':
   if not u or u['must_change'] or u['role'] not in ('admin','approver') or u['mfa_secret']:raise Err(403,'غير مسموح.')
   if p.endswith('/setup'):
    if not verify(raw_password(d,'password'),u['password']):raise Err(400,'كلمة المرور غير صحيحة.')
    secret=v9.new_secret();c.execute('UPDATE users SET mfa_pending=? WHERE id=?',(seal(secret),u['id']));return ok({'secret':secret})
   if not u['mfa_pending']:raise Err(400,'ابدأ الإعداد أولاً.')
   secret=unseal(u['mfa_pending']).decode();step=v9.match_totp(secret,d.get('otp'),-1)
   if step is None:
    c.execute('UPDATE users SET mfa_pending=NULL WHERE id=?',(u['id'],));c.commit();raise Err(400,'رمز غير صحيح؛ ابدأ إعداد المفتاح من جديد.')
   c.execute('UPDATE users SET mfa_secret=mfa_pending,mfa_pending=NULL,mfa_last=? WHERE id=?',(step,u['id']));c.execute('DELETE FROM sessions WHERE user_id=? AND token<>?',(u['id'],digest(get_cookie(e))));audit(c,u['id'],'mfa.enabled',u['id']);return ok({'ok':True})
  if p.startswith('/api/admin/'):
   must(u,'admin'); what=p.split('/')[-1]
   if what=='users' and m=='GET':return ok([public_user(x) for x in c.execute('SELECT * FROM users ORDER BY id')])
   if what=='create' and m=='POST':
    username=field(d,'username',40).lower();valid_user(username);name=field(d,'name',100);role=d.get('role');pw=d.get('password');valid_pass(pw)
    if role not in ROLES:raise Err(400,'دور غير صالح.')
    if c.execute('SELECT 1 FROM users WHERE username=%s',(username,)).fetchone():raise Err(409,'اسم المستخدم مستخدم.')
    i=c.execute('INSERT INTO users(username,name,role,password,created) VALUES(?,?,?,?,?)',(username,name,role,password_hash(pw),now())).lastrowid;audit(c,u['id'],'user.created',i);return ok({'ok':True})
   if what in ('reset','toggle','revoke','mfa-reset') and m=='POST':
    i=d.get('id');row=c.execute('SELECT * FROM users WHERE id=?',(i,)).fetchone()
    if not row or row['id']==u['id']:raise Err(400,'لا يمكن إدارة حسابك من هذا الخيار.')
    if what=='reset':pw=d.get('password');valid_pass(pw);c.execute('UPDATE users SET password=?,must_change=1,mfa_pending=NULL WHERE id=?',(password_hash(pw),i))
    if what=='mfa-reset':
     if not verify(raw_password(d,'password'),u['password']):raise Err(400,'كلمة مرور الآدمن غير صحيحة.')
     c.execute('UPDATE users SET mfa_secret=NULL,mfa_pending=NULL,mfa_last=-1,must_change=1 WHERE id=?',(i,))
    if what=='toggle':c.execute('UPDATE users SET active=? WHERE id=?',(0 if row['active'] else 1,i))
    c.execute('DELETE FROM sessions WHERE user_id=?',(i,));audit(c,u['id'],'user.'+what,i);return ok({'ok':True})
   if what=='audit' and m=='GET':return ok([dict(x) for x in c.execute('SELECT a.id,a.action,a.target,a.created,u.username FROM audit a LEFT JOIN users u ON u.id=a.actor ORDER BY a.id DESC LIMIT 300')])
   if what=='health' and m=='GET':return ok({'database':c.execute('PRAGMA quick_check').fetchone()[0],'users':c.execute('SELECT count(*) FROM users').fetchone()[0],'assessments':c.execute('SELECT count(*) FROM assessments').fetchone()[0],'quotes':c.execute('SELECT count(*) FROM quotes').fetchone()[0],'time':now(),'version':'9.0'})
  if p=='/api/tickets' and m=='GET':
   must(u);q='SELECT t.*,u.username FROM tickets t JOIN users u ON u.id=t.owner';return ok([{**dict(x),**{k:unseal(x[k]).decode() for k in ('subject','description','reply')}} for x in c.execute(q+(' WHERE t.owner=?' if u['role']!='admin' else '')+' ORDER BY t.id DESC',() if u['role']=='admin' else (u['id'],))])
  if p=='/api/tickets' and m=='POST':
   must(u);subject=field(d,'subject',150);description=field(d,'description',3000);i=c.execute('INSERT INTO tickets(owner,subject,description,status,created,updated) VALUES(?,?,?,?,?,?)',(u['id'],seal(subject),seal(description),'open',now(),now())).lastrowid;audit(c,u['id'],'ticket.created',i);return ok({'id':i})
  if p=='/api/tickets/update' and m=='POST':
   must(u,'admin');i=d.get('id');st=d.get('status');reply=field(d,'reply',3000,False)
   if st not in ('open','working','closed'):raise Err(400,'حالة غير صالحة.')
   if not c.execute('UPDATE tickets SET status=?,reply=?,updated=? WHERE id=?',(st,seal(reply),now(),i)).rowcount:raise Err(404,'الطلب غير موجود.')
   audit(c,u['id'],'ticket.updated',i);return ok({'ok':True})
  if p=='/api/settings' and m=='GET':
   must(u,'employee','approver');return ok({'valid_days':VALID_DAYS,'discount_limit':str(DISCOUNT_LIMITS[u['role']])})
  if p=='/api/notifications' and m=='GET':
   must(u,'employee','approver');return ok([dict(r) for r in c.execute('SELECT * FROM notifications WHERE owner=? ORDER BY id DESC LIMIT 100',(u['id'],))])
  if p=='/api/notifications/read' and m=='POST':
   must(u,'employee','approver');c.execute('UPDATE notifications SET seen=1 WHERE owner=?',(u['id'],));return ok({'ok':True})
  if p=='/api/dashboard' and m=='GET':
   must(u,'approver');groups={};status_counts={};value=Decimal(0);total=0;contracted=0
   for q in c.execute('SELECT q.*,u.name,u.username FROM quotes q JOIN users u ON u.id=q.owner'):
    st=quote_status(q);status_counts[st]=status_counts.get(st,0)+1;total+=1;contracted+=st=='contracted';v=Decimal(unpack(q['totals'])['net']);value+=v
    g=groups.setdefault(q['username'],{'name':q['name'],'issued':0,'accepted':0,'contracted':0,'net':Decimal(0)});g['issued']+=1;g['accepted']+=st in ('accepted','contracted');g['contracted']+=st=='contracted';g['net']+=v
   for r in groups.values():r['net']=str(r['net']);r['conversion']=round(100*r['contracted']/r['issued'],2)
   return ok({'quotes':total,'clients':c.execute('SELECT count(DISTINCT client_id) FROM quotes').fetchone()[0],'net':str(value),'contracted':contracted,'conversion':round(100*contracted/total,2) if total else 0,'status':status_counts,'staff':list(groups.values())})
  if p=='/api/assessments' and m=='GET':
   must(u,'employee','approver');sql='SELECT a.id,a.owner,a.revision,a.state,a.updated,a.snapshot,a.client_id,u.name FROM assessments a JOIN users u ON u.id=a.owner'; rows=c.execute(sql+(' WHERE a.owner=?' if u['role']=='employee' else '')+' ORDER BY a.updated DESC',(u['id'],) if u['role']=='employee' else ())
   return ok([{'id':r['id'],'name':unpack(r['snapshot'])['form'].get('clientName',''),'owner':r['name'],'state':r['state'],'updated':r['updated'],'client_id':r['client_id'],'quote':quote_public(q) if (q:=c.execute('SELECT * FROM quotes WHERE id=?',(r['id'],)).fetchone()) else None} for r in rows])
  ma=re.fullmatch(r'/api/assessments/(wfx-[0-9a-f-]{36})(?:/(approve|rework|issue|pdf|status))?',p)
  if ma:
   must(u,'employee','approver');aid,act=ma.groups();row=access(c,u,aid)
   if not act and m=='GET':
    if not row:raise Err(404,'السجل غير موجود.')
    return ok(record(row))
   if not act and m=='POST':return ok(record(persist(c,u,aid,d)))
   if act in ('approve','rework') and m=='POST':
    must(u,'approver')
    if not row or row['state']=='issued':raise Err(409,'لا يمكن تعديل اعتماد هذا السجل.')
    if d.get('revision')!=row['revision']:raise Err(409,'السجل تغير. أعد فتحه.')
    s=unpack(row['snapshot']);note=field(d,'note',1000,act=='rework')
    if row['owner']==u['id']:raise Err(403,'لا يمكن اعتماد أو إعادة عرضك بنفسك.')
    if act=='approve':totals(s);enforce_discount(s,'approver')
    c.execute('UPDATE assessments SET state=?,approved_hash=?,approved_by=?,approved_at=?,approval_note=?,revision=revision+1,updated=? WHERE id=?',('approved' if act=='approve' else 'rework',fingerprint(s) if act=='approve' else None,u['id'],now(),seal(note),now(),aid));audit(c,u['id'],'quote.'+act,aid);notify(c,row['owner'],aid,act);return ok(record(access(c,u,aid)))
   if act=='issue' and m=='POST':
    if not row:raise Err(404,'احفظ التقييم أولاً.')
    old=c.execute('SELECT id,reference,expires FROM quotes WHERE id=?',(aid,)).fetchone()
    if old:return ok({'id':aid,'alreadyIssued':True,'reference':old['reference'],'expires':old['expires']})
    if row['state']!='approved' or row['revision']!=d.get('revision'):raise Err(409,'يلزم اعتماد آخر نسخة من التقييم قبل الإصدار.')
    s=unpack(row['snapshot']);
    if row['approved_hash']!=fingerprint(s):raise Err(409,'الاعتماد غير صالح بعد التعديل.')
    t,lines=totals(s,True);enforce_discount(s,'approver')
    if not row['client_id']:raise Err(409,'رقم العميل غير متاح.')
    day=v9.local_day();expiry=str(day+timedelta(days=VALID_DAYS));reference='WLX-'+str(day.year)+'-'+secrets.token_hex(5).upper()
    pdf=v9.pdf_quote(s,lines,t,reference,row['client_id'],str(day),expiry)
    c.execute('INSERT INTO quotes(id,owner,issuer,snapshot,totals,pdf,pdf_hash,issued,reference,client_id,expires,status,status_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',(aid,row['owner'],u['id'],row['snapshot'],seal(enc(t)),seal(pdf),hashlib.sha256(pdf).hexdigest(),now(),reference,row['client_id'],expiry,'issued',now()));c.execute("UPDATE assessments SET state='issued',revision=revision+1,updated=? WHERE id=?",(now(),aid));audit(c,u['id'],'quote.issued',aid);return ok({'id':aid,'totals':t,'reference':reference,'expires':expiry})
   if act=='status' and m=='POST':
    if not row:raise Err(404,'السجل غير موجود.')
    q=c.execute('SELECT * FROM quotes WHERE id=?',(aid,)).fetchone()
    if not q:raise Err(404,'العرض غير صادر.')
    current=quote_status(q);target=d.get('status');allowed={'issued':{'sent','accepted','rejected'},'sent':{'accepted','rejected'},'accepted':{'contracted'}}
    if target not in allowed.get(current,set()):raise Err(409,'انتقال الحالة غير مسموح.')
    if target=='contracted':must(u,'approver')
    ref=field(d,'contract_ref',150,target=='contracted') if target=='contracted' else ''
    c.execute('UPDATE quotes SET status=?,contract_ref=?,status_at=? WHERE id=?',(target,seal(ref) if ref else None,now(),aid));audit(c,u['id'],'quote.status.'+target,aid);return ok(quote_public(c.execute('SELECT * FROM quotes WHERE id=?',(aid,)).fetchone()))
   if act=='pdf' and m=='GET':
    if not row:raise Err(404,'السجل غير موجود.')
    q=c.execute('SELECT pdf,pdf_hash FROM quotes WHERE id=?',(aid,)).fetchone()
    if not q:raise Err(404,'لم يصدر عرض بعد.')
    pdf=unseal(q['pdf']);
    if not hmac.compare_digest(hashlib.sha256(pdf).hexdigest(),q['pdf_hash']):raise Err(409,'فشل التحقق من سلامة ملف العرض؛ تواصل مع الدعم.')
    audit(c,u['id'],'quote.downloaded',aid);return response(start,200,pdf,'application/pdf',[('Content-Disposition',f'attachment; filename="Wolflex_{aid}.pdf"')])
  if m=='GET':
   if p=='/':return redirect('/admin' if u and not u['must_change'] and u['role']=='admin' else '/pricing' if u and not u['must_change'] else '/account' if u else '/login')
   if p in ('/pricing','/admin','/support','/dashboard','/quotes') and u and not u['must_change'] and u['role'] in ('admin','approver') and not u['mfa_secret']:return redirect('/mfa')
   pages={'/mfa':'mfa.html','/dashboard':'dashboard.html','/quotes':'quotes.html','/login':'login.html','/account':'account.html','/admin':'admin.html','/pricing':'pricing.html','/support':'support.html','/bridge.js':'bridge.js','/common.js':'common.js','/ui.css':'ui.css','/logo.png':'logo.png'}
   if p in pages:
    if p in ('/pricing','/admin','/support','/account','/mfa','/dashboard','/quotes') and not u:return redirect('/login')
    if p in ('/pricing','/admin','/support','/mfa','/dashboard','/quotes') and u['must_change']:return redirect('/account')
    if p=='/admin':must(u,'admin')
    if p in ('/pricing','/quotes'):must(u,'employee','approver')
    if p=='/dashboard':must(u,'approver')
    f=ROOT/'web'/pages[p];ct={'.html':'text/html; charset=utf-8','.js':'application/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.png':'image/png'}[f.suffix];return response(start,200,f.read_bytes(),ct)
  raise Err(404,'المسار غير موجود.')
 except Err as ex:
  if c.in_transaction:c.rollback()
  return response(start,ex.code,{'error':ex.msg})
 except Exception:
  if c.in_transaction:c.rollback()
  traceback.print_exc();return response(start,500,{'error':'خطأ داخلي. تواصل مع الدعم الفني.'})
 finally:c.close()

if __name__=='__main__':
 init();cmd=sys.argv[1] if len(sys.argv)>1 else 'serve'
 if cmd=='create-admin':
  username=(sys.argv[2] if len(sys.argv)>2 else 'admin').lower();valid_user(username);pw=getpass.getpass('Temporary password (min 12 chars): ');valid_pass(pw)
  if pw!=getpass.getpass('Confirm: '):sys.exit('Passwords do not match')
  with closing(connect()) as c:c.execute('INSERT INTO users(username,name,role,password,created) VALUES(?,?,?,?,?)',(username,'System Administrator','admin',password_hash(pw),now()))
  print('Admin created; password change required on first login.')
 elif cmd=='recover-admin':
  if len(sys.argv)!=3:sys.exit('Usage: python app.py recover-admin username (offline; authorized IT only)')
  name=sys.argv[2];pw=getpass.getpass('New temporary password: ');valid_pass(pw)
  if pw!=getpass.getpass('Confirm: '):sys.exit('Passwords do not match')
  with closing(connect()) as c:
   c.execute('BEGIN IMMEDIATE');row=c.execute("SELECT id FROM users WHERE username=%s AND role='admin'",(name,)).fetchone()
   if not row:sys.exit('Admin not found')
   c.execute('UPDATE users SET password=?,active=1,must_change=1,mfa_secret=NULL,mfa_pending=NULL,mfa_last=-1 WHERE id=?',(password_hash(pw),row['id']));c.execute('DELETE FROM sessions WHERE user_id=?',(row['id'],));audit(c,None,'admin.recovered',row['id']);c.commit()
  print('Admin recovered; password change and MFA required.')
 elif cmd=='backup':
  if len(sys.argv)!=3:sys.exit('Usage: python app.py backup /secure/path/backup.sqlite3')
  dest=Path(sys.argv[2]);dest.parent.mkdir(parents=True,exist_ok=True)
  if dest.exists():sys.exit('Backup destination already exists')
  with closing(connect()) as c,closing(sqlite3.connect(':memory:')) as b:
   c.backup(b);raw=b.serialize()
  with os.fdopen(os.open(dest,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as f:f.write(seal(raw))
  print('Encrypted backup created:',dest)
 elif cmd=='restore-backup':
  if len(sys.argv)!=4:sys.exit('Usage: python app.py restore-backup encrypted-file new-db-path (offline)')
  target=Path(sys.argv[3]);raw=CRYPT.decrypt(Path(sys.argv[2]).read_bytes())
  if not raw.startswith(b'SQLite format 3\x00'):sys.exit('Invalid backup')
  with os.fdopen(os.open(target,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as f:f.write(raw)
  with closing(sqlite3.connect(target)) as b:
   if b.execute('PRAGMA integrity_check').fetchone()[0]!='ok':sys.exit('Restore integrity check failed')
  print('Restored:',target)
 elif cmd=='serve':
  print('Development only:',ORIGIN);make_server('127.0.0.1',int(os.getenv('PORT','8000')),app).serve_forever()
 else:sys.exit('Unknown command')
else:init()
