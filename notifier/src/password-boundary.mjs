// Trusted independent owner host only. High entropy random key; no human-chosen password, no registration/reset.
// Password record is salted SHA256 of a privately generated random 256-bit key; stored only as Worker secret.
import {AdminError} from './admin-boundary.mjs';
import {b64} from './protocol.mjs';
const te=new TextEncoder(),TOKEN=/^[A-Za-z0-9_-]{43}$/,KEY=/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/,SALT=/^[A-Za-z0-9_-]{21}[AQgw]$/;
const S='__Host-xiaoying-password',C='x-owner-csrf';
const must=(v,c='owner_verification_failed',s=403)=>{if(!v)throw new AdminError(c,s)};
const random=()=>b64(crypto.getRandomValues(new Uint8Array(32)));
const hash=async v=>b64(new Uint8Array(await crypto.subtle.digest('SHA-256',te.encode(v))));
const bytes=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-s.length%4)%4)),x=>x.charCodeAt(0));
const token=x=>{must(typeof x==='string'&&TOKEN.test(x)&&bytes(x).length===32&&b64(bytes(x))===x);return x};
export function validPasswordRecord(v){return typeof v==='string'&&/^v1\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{43}$/.test(v)&&SALT.test(v.split('$')[1])&&KEY.test(v.split('$')[2])}
export async function passwordRecord(password,salt){must(KEY.test(password)&&SALT.test(salt));return 'v1$'+salt+'$'+await hash('xiaoying-owner-password-v1:'+salt+':'+password)}
export function sqlitePasswordStore(sql,tx){
 sql.exec("CREATE TABLE IF NOT EXISTS owner_password_state(id INTEGER PRIMARY KEY CHECK(id=1),state TEXT NOT NULL)");
 return Object.freeze({read(){const r=sql.exec('SELECT state FROM owner_password_state WHERE id=1').toArray()[0];return r?JSON.parse(r.state):{epoch:null,session:null,questions:[],rate:{}}},mutate(fn){return tx(()=>{const s=this.read();const r=fn(s);must(!(r instanceof Promise),'invalid_transaction',503);sql.exec("INSERT INTO owner_password_state VALUES(1,?) ON CONFLICT(id) DO UPDATE SET state=excluded.state",JSON.stringify(s));return r})}});
}
const sensitive=new Set(['oauth:start','approval:commit','owner:test','owner:arm','owner:disarm']);
const reads={'owner:diagnose':'/admin/mcp-check','oauth:callback':'/admin/oauth/callback','approval:present':'/admin/approval/present','owner:status':'/admin/status','owner:preview':'/admin/action/preview','owner:plan':'/admin/action/options'};
const cookie=(t,age)=>S+'='+t+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+age;
export async function createPasswordBoundary({origin,ownerEmail,record,store,currentFingerprint,now=Date.now}){
 must(validPasswordRecord(record),'owner_auth_not_configured',503);
 const epoch=await hash('xiaoying-owner-epoch-v1:'+record),salt=record.split('$')[1],expected=record.split('$')[2],hmacKey=k=>crypto.subtle.importKey('raw',bytes(k),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']),label=te.encode('xiaoying-owner-constant-time-v1');
 const verifier=await hmacKey(expected);
 function route(req,path,method='POST',originRequired=true){
  const u=new URL(req.url);must(u.origin===origin&&u.pathname===path&&req.method===method&&(!originRequired||req.headers.get('origin')===origin)&&(path==='/admin/oauth/callback'||!u.search)&&!['authorization','x-wake-ts','x-wake-nonce','x-wake-signature'].some(x=>req.headers.has(x)));
  if(method==='POST')must(req.headers.get('content-type')?.split(';')[0].trim()==='application/json');
 }
 function sync(s){if(s.epoch!==epoch){s.epoch=epoch;s.session=null;s.questions=[];s.rate={}}}
 store.mutate(sync);
 function rate(kind,max){store.mutate(s=>{sync(s);const t=now(),r=s.rate[kind];s.rate[kind]=!r||t-r.since>=60000||t<r.since?{since:t,count:1}:{...r,count:r.count+1};must(s.rate[kind].count<=max,'owner_rate_limit',429)})}
 async function password(p){must(typeof p==='string'&&KEY.test(p),'owner_verification_failed');const derived=await hash('xiaoying-owner-password-v1:'+salt+':'+p),sig=await crypto.subtle.sign('HMAC',await hmacKey(derived),label);must(await crypto.subtle.verify('HMAC',verifier,sig,label))}
 async function session(req,csrf){const matches=(req.headers.get('cookie')||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(S+'='));must(matches.length===1);const sid=token(matches[0].slice(S.length+1));return {sid,sh:await hash(sid),ch:csrf?await hash(token(req.headers.get(C))):null}}
 function validate(s,p){must(s.epoch===epoch&&s.session?.hash===p.sh&&s.session.expires>now()&&(!p.ch||s.session.csrf===p.ch),'owner_session_required');return s.session}
 const facts=(p,extra={})=>({ownerVerified:true,sessionVerified:true,email:ownerEmail,principalId:epoch,sessionId:p.sid,...extra});
 function fingerprint(a,b){const f=currentFingerprint(a,b);must(typeof f==='string'&&f.length>0&&f.length<=512,'owner_plan_stale',409);return f}
 function challenge(s,p,a,b,id,fp){validate(s,p);const q=s.questions.find(x=>x.id===id);must(q&&q.action===a&&q.binding===b&&q.session===p.sh&&q.csrf===p.ch&&q.fp===fp&&q.expires>now(),'owner_plan_stale',409);return q}
 return Object.freeze({
 async login(req,pwd){route(req,'/admin/password/login');rate('login',10);await password(pwd);const sid=random(),csrf=random(),[sh,ch]=await Promise.all([hash(sid),hash(csrf)]);store.mutate(s=>{sync(s);s.session={hash:sh,csrf:ch,expires:now()+600000};s.questions=[]});return {status:'authenticated',csrf,setCookie:cookie(sid,600)}},
 async refreshCsrf(req){route(req,'/admin/session/refresh');must(req.headers.get('x-admin-view')==='1');const p=await session(req,false),csrf=random(),ch=await hash(csrf);store.mutate(s=>{validate(s,p);s.session.csrf=ch;s.questions=[]});return {csrf}},
 async logout(req){route(req,'/admin/logout');const p=await session(req,true);store.mutate(s=>{validate(s,p);s.session=null;s.questions=[]});return {status:'logged_out',setCookie:cookie('',0)}},
 async startAction(req,{action,binding}){route(req,'/admin/action/options');must(sensitive.has(action));token(binding);const p=await session(req,true),fp=fingerprint(action,binding),id=random();store.mutate(s=>{const a=validate(s,p);if(action==='oauth:start')must(a.expires-now()>=300000,'reauthenticate_before_oauth');s.questions=s.questions.filter(q=>q.expires>now());must(s.questions.length<8,'owner_plan_limit',429);s.questions.push({id,action,binding,session:p.sh,csrf:p.ch,fp,expires:now()+90000})});return {challengeId:id}},
 async verifyTrustedOwner(input,{action,binding='',origin:requestedOrigin,requireUserVerification}){
  must(requestedOrigin===origin);const req=input?.request;must(req instanceof Request);
  if(Object.hasOwn(reads,action)){must(requireUserVerification===false);const get=action==='owner:status'||action==='oauth:callback';route(req,reads[action],get?'GET':'POST',!get);const p=await session(req,!get);validate(store.read(),p);return facts(p,{csrfVerified:!get})}
  must(sensitive.has(action)&&requireUserVerification===true);route(req,'/admin/action/commit');token(binding);const id=token(input?.proof?.challengeId),r=input?.proof?.response;must(r&&Object.keys(r).length===1&&Object.hasOwn(r,'password'));
  const p=await session(req,true),fp=fingerprint(action,binding);challenge(store.read(),p,action,binding,id,fp);rate('confirm',6);await password(r.password);
  store.mutate(s=>{challenge(s,p,action,binding,id,fp);must(fingerprint(action,binding)===fp,'owner_plan_stale',409);s.questions=s.questions.filter(q=>q.id!==id)});
  return facts(p,{ownerCredentialsVerified:true,verificationMethod:'random-owner-password',csrfVerified:true,action,actionBinding:binding})
 }
 });
}
