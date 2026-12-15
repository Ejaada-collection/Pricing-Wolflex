"""Security, customer identity and official server-side PDF helpers."""
import sqlite3
import os, re, base64, hashlib, hmac, struct, time, secrets, json, html, unicodedata
from pathlib import Path
from datetime import datetime, timezone, timedelta
from decimal import Decimal, ROUND_HALF_UP
from contextlib import closing
from zoneinfo import ZoneInfo
from cryptography.fernet import Fernet
ROOT=Path(__file__).resolve().parent

def key_for(db,secure):
 p=Path(os.getenv('WLX_KEY_FILE',str(db)+'.key'))
 if secure and not os.getenv('WLX_KEY_FILE'):raise RuntimeError('WLX_KEY_FILE required for HTTPS deployment')
 if not p.exists():
  if secure:raise RuntimeError('Provision key file before deployment')
  if db.exists():
   with closing(sqlite3.connect(str(db))) as c:
    if c.execute("SELECT 1 FROM sqlite_master WHERE name='system_meta'").fetchone():raise RuntimeError('Existing V9 database has no key file; restore original key')
  p.parent.mkdir(parents=True,exist_ok=True)
  try:
   with os.fdopen(os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as f:f.write(Fernet.generate_key())
  except FileExistsError:pass
 key=p.read_bytes().strip(); return Fernet(key),base64.urlsafe_b64decode(key)

def totp(secret,step):
 h=hmac.new(base64.b32decode(secret),struct.pack('>Q',step),hashlib.sha1).digest();i=h[-1]&15
 return f'{(struct.unpack(">I",h[i:i+4])[0]&0x7fffffff)%1000000:06}'
def match_totp(secret,code,last):
 if not isinstance(code,str) or not re.fullmatch(r'[0-9]{6}',code):return None
 t=int(time.time())//30
 return next((i for i in (t,t-1,t+1) if i>last and hmac.compare_digest(totp(secret,i),code)),None)
def new_secret():return base64.b32encode(secrets.token_bytes(20)).decode()
def normalize_phone(s):
 s=''.join(str(unicodedata.decimal(c)) for c in s if c.isdecimal())
 if s.startswith('00'):s=s[2:]
 if len(s)==10 and s.startswith('05'):s='966'+s[1:]
 if len(s)==9 and s.startswith('5'):s='966'+s
 return s

def normalize_name(s):return ' '.join(unicodedata.normalize('NFKC',s).casefold().split())
def local_day():return datetime.now(ZoneInfo('Asia/Riyadh')).date()

def pdf_quote(s,rows,totals,reference,client_ref,issued,expiry):
 e=lambda x:html.escape(str(x or '—'))
 m=lambda x:f'{float(x):,.2f}'
 f=s['form']; foreign=f.get('foreignOn')=='yes'
 logo=base64.b64encode((ROOT/'web/logo.png').read_bytes()).decode(); footer=base64.b64encode((ROOT/'web/footer.png').read_bytes()).decode()
 cats={'legal':'الخدمات القانونية','ip':'الملكية الفكرية','residency':'الإقامة المميزة','foreign':'تأسيس الشركات الأجنبية'}
 parts=[];general=Decimal(str(f.get('finalDiscount') or '0').translate(str.maketrans('٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹٫٬','01234567890123456789.,')).replace(',','').replace('،','').replace(' ',''));rnd=lambda n:Decimal(n).quantize(Decimal('.01'),rounding=ROUND_HALF_UP); group_nets={}
 for cat in cats:
  ls=[r for r in rows if r['cat']==cat]
  if not ls:continue
  pre=sum(Decimal(r['net']) for r in ls);net=pre-rnd(pre*general/100);vat=rnd(net*Decimal(str(s['policy']['vat'])));gov=sum(Decimal(r['gov']) for r in ls);group_nets[cat]=net
  parts.append('<h3>'+cats[cat]+'</h3><table><thead><tr><th>الخدمة</th><th>العدد</th><th>أتعاب الوحدة</th><th>الخصم</th><th>الأتعاب قبل الخصم العام</th><th>رسوم حكومية</th></tr></thead><tbody>'+''.join(f'<tr><td>{e(r["name"])}</td><td>{r["qty"]}</td><td>{m(r["unit"])}</td><td>{m(r["discount"])}%</td><td>{m(r["net"])}</td><td>{m(r["gov"])}</td></tr>' for r in ls)+'</tbody></table><p><b>صافي أتعاب القسم: '+m(net)+' ر.س</b> · الضريبة: '+m(vat)+' · الرسوم: '+m(gov)+' · الإجمالي: '+m(net+vat+gov)+' ر.س</p>')
 extra=''
 if foreign:
  detail=json.loads((ROOT/'foreign_details.json').read_text());fee_rows=[]
  def number(v):return Decimal(str(v or '0').translate(str.maketrans('٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹٫٬','01234567890123456789.,')).replace(',','').replace('،','').replace(' ',''))
  for i,x in enumerate(detail['FOREIGN_GOV']):
   qty=max(0,int(number(f.get(f'foreignGov{i}Qty'))));rate=max(Decimal(0),number(f.get(f'foreignGov{i}Rate')))
   if f.get(f'foreignGov{i}Enabled')=='yes' and qty>0:fee_rows.append(f'<tr><td>{e(x["label"])}</td><td>{qty}</td><td>{m(rate)}</td><td>{m(rnd(rate*qty))}</td></tr>')
  extra='<h3>تأسيس الشركة الأجنبية</h3><p>بلد المستثمر: '+e(f.get('foreignCountry'))+' · الشكل القانوني: '+e(f.get('foreignEntity'))+' · الشركة الأم: '+e(f.get('foreignParent'))+' · المدير: '+e(f.get('foreignManager'))+'</p>'
  if fee_rows:extra+='<h3>الرسوم الحكومية والمصروفات المقدرة</h3><table><thead><tr><th>البند</th><th>العدد</th><th>رسوم الوحدة</th><th>الإجمالي</th></tr></thead><tbody>'+''.join(fee_rows)+'</tbody></table>'
  extra+='<h3>المستندات المطلوبة</h3><ol>'+''.join('<li>'+e(x)+' — '+e(f.get('foreignDoc'+str(i)) or 'لم يحدد')+'</li>' for i,x in enumerate(detail['FOREIGN_DOCS']))+'</ol><h3>الخدمات المشمولة</h3><ol>'+''.join('<li>'+e(x)+'</li>' for x in detail['FOREIGN_SCOPE'])+'</ol><h3>البرنامج الزمني التقديري</h3><table><thead><tr><th>المرحلة</th><th>المدة التقريبية (يوم)</th></tr></thead><tbody>'+''.join('<tr><td>'+e(x['label'])+'</td><td>'+str(x['days'])+'</td></tr>' for x in detail['FOREIGN_PHASES'])+'</tbody></table>'
  first=rnd(group_nets['foreign']/2);extra+='<p>الدفعة الأولى قبل بدء العمل: '+m(first)+' ر.س · الدفعة الثانية بعد إصدار السجل التجاري: '+m(group_nets['foreign']-first)+' ر.س (أتعاب فقط، دون الضريبة والرسوم).</p>'
 if f.get('residencyOn')=='yes':
  products={'limited':'محددة المدة (سنة قابلة للتجديد)','permanent':'غير محددة المدة (دائمة)','talent':'الكفاءة الاستثنائية','gifted':'الموهبة','investor':'مستثمر أعمال','entrepreneur':'رائد أعمال','property':'مالك عقار'}
  extra+='<h3>الإقامة المميزة</h3><p>المنتج: '+e(products.get(f.get('resProduct')))+'</p>'
 html_doc=f'''<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><style>@page{{size:A4;margin:14mm 13mm 29mm;@bottom-center{{content:element(foot)}}}}body{{font-family:'Noto Sans Arabic',sans-serif;color:#17313b;font-size:10pt;line-height:1.65;overflow-wrap:anywhere}}header{{border-bottom:3px solid #be9877;padding-bottom:6mm}}header img{{width:95mm}}h1{{font-size:21pt;margin:3mm 0}}h3{{font-size:12pt;color:#16323c;background:#eef4f5;padding:2mm;break-after:avoid}}table{{width:100%;border-collapse:collapse;table-layout:fixed;font-size:8.5pt}}td,th{{border-bottom:1px solid #dce5e7;padding:2mm;text-align:right;vertical-align:top}}th{{background:#f3f6f7}}th:first-child{{width:34%}}tr{{break-inside:avoid}}.total{{background:#eef4f5;padding:4mm;break-inside:avoid}}.total p{{margin:1mm}}.foot{{position:running(foot);width:180mm}}.foot img{{width:174mm}}.ref{{direction:ltr;unicode-bidi:isolate}}small{{color:#657981}}</style><div class="foot"><img src="data:image/png;base64,{footer}"></div><header><img src="data:image/png;base64,{logo}"><h1>عرض سعر الخدمات</h1><p>رقم العرض: <b class="ref">{e(reference)}</b> · رقم العميل: <span class="ref">{e(client_ref)}</span></p><p>تاريخ الإصدار: {e(issued)} · صالح حتى: {e(expiry)}</p></header><h3>بيانات العميل</h3><p><b>{e(f.get('clientName'))}</b> · {e(f.get('city'))}<br>مسؤول التواصل: {e(f.get('contactName'))} · <span class="ref">{e(f.get('phone'))}</span></p><p>نشاط العميل: {e(f.get('activity'))}<br>نطاق الطلب: {e(f.get('brief'))}</p>{''.join(parts)}{extra}<div class="total"><p>الخصم العام: {e(f.get('finalDiscount','0'))}%</p><p>صافي الأتعاب: {m(totals['net'])} ر.س</p><p>ضريبة القيمة المضافة: {m(totals['vat'])} ر.س</p><p>الرسوم الحكومية (تقديرية): {m(totals['gov'])} ر.س</p><p><b>الإجمالي: {m(totals['grand'])} ر.س</b></p></div><p><small>الرسوم الحكومية منفصلة عن أتعاب وولفليكس وقابلة للتحديث وفق الجهات المختصة. هذا العرض صادر من النظام بعد الاعتماد الداخلي، ولا يعتبر عقداً ملزماً قبل استكمال التعاقد.</small></p></html>'''
 try:
     from weasyprint import HTML
     return HTML(string=html_doc).write_pdf()
 except Exception as exc:
     raise RuntimeError(
        f"PDF generation failed: {exc}"
    ) from exc
