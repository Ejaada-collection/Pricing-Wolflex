import os,sys,tempfile,threading
from pathlib import Path
from contextlib import closing
from wsgiref.simple_server import make_server
from playwright.sync_api import sync_playwright
os.chdir(Path(__file__).resolve().parents[1]);sys.path.insert(0,str(Path.cwd()/'tests'));from test_api import app,Client,PW,NEW
with closing(app.connect()) as c:c.execute('INSERT INTO users(username,name,role,password,created) VALUES(?,?,?,?,?)',('browser','Browser test','employee',app.password_hash(PW),app.now()))
cli=Client();assert cli.login('browser')[0]==200;assert cli.change()[0]==200;assert cli.login('browser',NEW)[0]==200
with sync_playwright() as p:
 b=p.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox','--disable-dev-shm-usage']);ctx=b.new_context();page=ctx.new_page();errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
 def wsgi(path,body):
  status,data,_=cli.req(path,body);return {'status':status,'data':data}
 page.expose_function('wlxTestApi',wsgi)
 html=Path('web/pricing.html').read_text();html=html.replace('<script src="/common.js"></script>','<script>'+Path('web/common.js').read_text()+'</script>').replace('<script src="/bridge.js"></script>','<script>'+Path('web/bridge.js').read_text()+'</script>')
 html=html.replace('<head>','<head><script>window.fetch=async (path,opts={})=>{const r=await window.wlxTestApi(path,opts.body?JSON.parse(opts.body):null);return {ok:r.status>=200&&r.status<300,status:r.status,json:async()=>r.data};};if(!crypto.randomUUID)Object.defineProperty(crypto,"randomUUID",{value:()=>"10000000-1000-4000-8000-"+String(Math.floor(Math.random()*1e12)).padStart(12,"0")});</script>',1)
 page.set_content(html,wait_until='domcontentloaded');page.wait_for_function("typeof ready!=='undefined'&&ready",timeout=10000)
 def step():return page.locator('.section.active').get_attribute('id')
 def nav(x):page.locator('[data-step="'+x+'"]').click()
 def choose(k,v):page.locator('[data-field="'+k+'"]').select_option(v)
 def fill(k,v):page.locator('[data-field="'+k+'"]').fill(v)
 nav('foreign');assert step()=='section-client'
 for k,v in {'clientName':'شركة تجريبية','contactName':'مستخدم تجريبي','phone':'0501234567','city':'الرياض','activity':'خدمات','brief':'طلب خدمة تجريبية للاختبار'}.items():fill(k,v)
 for k,v in {'clientType':'شركة','size':'small','branches':'1-3','branchDiff':'no','cases':'none'}.items():choose(k,v)
 nav('results');assert step()=='section-legal',step();choose('legalOn','yes');nav('results');assert step()=='section-legal';page.locator('[data-on="law-oral"]').check();page.locator('[data-qty="law-oral"]').fill('0');nav('ip');assert step()=='section-legal';page.locator('[data-qty="law-oral"]').fill('1');nav('ip');assert step()=='section-ip';choose('ipOn','no');nav('residency');assert step()=='section-residency';choose('residencyOn','yes');page.locator('[data-on="res-apply"]').check();nav('foreign');assert step()=='section-residency';choose('resProduct','limited');choose('resLocation','داخل السعودية');choose('resDocs','تحتاج استكمال');nav('foreign');assert step()=='section-residency';page.locator('[data-custom="res-apply"]').fill('1000');nav('foreign');assert step()=='section-foreign',(step(),page.locator('#section-residency .stage-validation').inner_text(),page.evaluate('stageErrors("residency")'));choose('foreignOn','yes');nav('results');assert step()=='section-foreign';fill('foreignCountry','السعودية');choose('foreignEntity','شركة ذات مسؤولية محدودة');fill('foreignParent','شركة أم');fill('foreignManager','مدير تجريبي');
 for i in range(5):choose('foreignDoc'+str(i),'قيد التجهيز')
 nav('results');assert step()=='section-results',page.locator('#section-foreign .stage-validation').inner_text();nav('legal');page.locator('[data-qty="law-oral"]').fill('0');nav('results');assert step()=='section-legal';page.locator('[data-qty="law-oral"]').fill('1');nav('results');assert step()=='section-results';nav('foreign');choose('foreignOn','no');nav('residency');choose('residencyOn','no');nav('legal');choose('legalOn','no');nav('results');assert step()=='section-legal';choose('legalOn','yes');page.locator('#nextStep').click();assert step()=='section-ip';assert not errors,errors;print('PASS browser DOM with real WSGI API bridge');b.close()

