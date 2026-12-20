'use strict';
let session=null;
async function api(path,body){const options={credentials:'same-origin',cache:'no-store'};if(body!==undefined){options.method='POST';options.headers={'Content-Type':'application/json','X-CSRF-Token':session?.csrf||''};options.body=JSON.stringify(body)}const r=await fetch(path,options);const data=await r.json();if(!r.ok){const e=new Error(data.error||'تعذر الاتصال');e.status=r.status;throw e}return data}
async function who(){session=await api('/api/me');return session.user}
async function logout(){await api('/api/logout',{});location.replace('/login')}
function by(id){return document.getElementById(id)}
function message(t,err=false){const el=by('message');if(el){el.textContent=t;el.className=err?'message error':'message';el.hidden=false}}
function safe(t){return String(t??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
const roleNames={employee:'موظف التسعير',approver:'صاحب صلاحية الاعتماد',admin:'آدمن التقنية'};
const ticketNames={open:'مفتوح',working:'قيد العمل',closed:'مغلق'};
async function run(fn){try{await fn()}catch(e){message(e.message,true)}}
function values(form){return Object.fromEntries(new FormData(form))}
