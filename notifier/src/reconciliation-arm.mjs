/* Isolated staged arm reconciliation coordinator. No network/provider calls.
   Instantiate only from real gateway config, inside trusted Notifier DO.
   All methods taking owner audit or gateway auth are internal, reached through
   existing branded owner service or authenticated gateway transport. */
import {UUID,exact,fail,pos,parseJson,unb64,b64} from './protocol.mjs';
const row=(s,q,...a)=>s.exec(q,...a).toArray()[0]??null;
const count=(s,q,...a)=>row(s,q,...a)?.n??0;
const must=(x,code,status=409)=>{if(!x)throw fail(code,status)};
const token=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x);
const nonnegative=x=>Number.isSafeInteger(x)&&x>=0;
const key=id=>'job:'+id;
const unresolvedAuto="SELECT count(*) n FROM wake_job WHERE kind='auto' AND state IN ('ready','await_fresh','preparing','dispatching','needs_user','approval_ready','approval_stale','unknown','blocked')";
const sameConfig=(p,c)=>p?.config_tag===c.tag&&p.floor===c.floor;
export async function armConfigTag(config,gatewayHmac){
 const k=unb64(gatewayHmac,32),j=config.publicKey;
 must(k.length===32&&UUID.test(config.site||'')&&typeof config.audience==='string'&&config.audience.length>0&&config.audience.length<=128&&nonnegative(config.floor)&&j?.kty==='EC'&&j.crv==='P-256'&&typeof j.x==='string'&&typeof j.y==='string'&&!Object.hasOwn(j,'d'),'notifier_unavailable',503);
 try{
  // Ensure import works; digest binds key epochs but never stores actual HMAC.
  await crypto.subtle.importKey('jwk',j,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  const h=b64(await crypto.subtle.digest('SHA-256',k));
  return b64(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['arm-config-v1',config.site,config.audience,config.floor,j.x,j.y,h]))));
 }finally{k.fill(0)}
}
export async function verifyReadiness(obj,config,now){
 must(exact(obj,['payload','signature']),'bad_readiness_attestation',400);
 const payload=unb64(obj.payload,2048),signature=unb64(obj.signature,64),a=parseJson(payload);
 must(signature.length===64&&Array.isArray(a)&&a.length===9,'bad_readiness_attestation',400);
 const [v,aud,site,challenge,iat,exp,participant,floor,state]=a;
 must(v==='wechat-mail-ready-v1'&&aud===config.audience&&site===config.site&&UUID.test(challenge||'')&&pos(iat)&&pos(exp)&&exp>iat&&exp-iat<=8000&&iat<=now+2000&&now<=exp&&participant==='personal'&&floor===config.floor&&nonnegative(floor)&&state==='ready','invalid_or_stale_readiness',409);
 let ok=false;
 try{const k=await crypto.subtle.importKey('jwk',config.publicKey,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);ok=await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},k,signature,payload)}catch{}
 must(ok,'invalid_readiness_signature',401);return {challenge,iat,exp,floor};
}
export class ReconciliationArm {
 constructor({sql,tx,gate,store,vault,ownerState,config,now=Date.now}){
  must(token(config.tag)&&nonnegative(config.floor)&&typeof ownerState?.read==='function','arm_manager_unconfigured',503);
  this.s=sql;this.tx=tx;this.gate=gate;this.store=store;this.vault=vault;this.ownerState=ownerState;this.c=Object.freeze(config);this.now=now;
  sql.exec("CREATE TABLE IF NOT EXISTS wake_arm_intent(id TEXT PRIMARY KEY,state TEXT NOT NULL,old_id TEXT NOT NULL,new_id TEXT NOT NULL,base_fp TEXT NOT NULL,config_tag TEXT NOT NULL,floor INTEGER NOT NULL,plan_id TEXT NOT NULL,binding TEXT NOT NULL,principal TEXT NOT NULL,session_hash TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,proof_challenge TEXT,finished INTEGER);CREATE UNIQUE INDEX IF NOT EXISTS wake_arm_pending ON wake_arm_intent(state) WHERE state='pending';CREATE TABLE IF NOT EXISTS wake_arm_readiness(challenge TEXT PRIMARY KEY,intent TEXT NOT NULL,expires INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0);CREATE TABLE IF NOT EXISTS wake_manual_resolution(id INTEGER PRIMARY KEY CHECK(id=1),old_id TEXT NOT NULL,new_id TEXT NOT NULL,old_row_rev INTEGER NOT NULL,old_journal_rev INTEGER NOT NULL,new_row_rev INTEGER NOT NULL,new_journal_rev INTEGER NOT NULL,grant_rev INTEGER NOT NULL,first_intent TEXT NOT NULL,config_tag TEXT NOT NULL,floor INTEGER NOT NULL,created INTEGER NOT NULL);CREATE TABLE IF NOT EXISTS wake_arm_activation(id INTEGER PRIMARY KEY CHECK(id=1),epoch INTEGER NOT NULL,config_tag TEXT NOT NULL,floor INTEGER NOT NULL,intent TEXT NOT NULL)");
 }
 resolution(){return row(this.s,'SELECT * FROM wake_manual_resolution WHERE id=1')}
 pending(){return row(this.s,"SELECT * FROM wake_arm_intent WHERE state='pending'")}
 active(){return row(this.s,'SELECT * FROM wake_arm_activation WHERE id=1')}
 ownerValid(p,now=this.now()){const s=this.ownerState.read();return !!(p&&s.epoch===p.principal&&s.session?.hash===p.session_hash&&s.session.expires>now)}
 livePending(now=this.now()){const p=this.pending();return p&&p.expires>now&&sameConfig(p,this.c)&&this.ownerValid(p,now)?p:null}
 validResolved(r,old,fresh){
  const v=this.resolution();
  return !!(v&&r&&old?.kind==='manual'&&old.state==='unknown'&&fresh?.kind==='manual'&&fresh.state==='accepted'&&this.store.getSync(key(old.id))!==null&&this.store.getSync(key(fresh.id))!==null&&v.old_id===r.old_id&&v.new_id===r.new_id&&v.old_row_rev===old.rev&&v.old_journal_rev===this.store.revSync(key(old.id))&&v.new_row_rev===fresh.rev&&v.new_journal_rev===this.store.revSync(key(fresh.id))&&v.config_tag===this.c.tag&&v.floor===this.c.floor);
 }
 candidate(oldId,newId){
  const g=this.gate,c=g.ctrl(),r=g.reconciliation(),old=g.job(oldId),fresh=g.job(newId),res=this.resolution();
  must(!c.armed&&r&&r.old_id===oldId&&r.new_id===newId&&oldId!==newId&&old?.kind==='manual'&&old.state==='unknown'&&old.rev===r.old_row_rev&&this.store.revSync(key(oldId))===r.old_journal_rev&&this.store.getSync(key(oldId))!==null&&fresh?.kind==='manual'&&fresh.state==='accepted'&&g.latestManual()?.id===newId&&this.store.getSync(key(newId))!==null&&g.unresolved()===1&&!g.inflight()&&!count(this.s,unresolvedAuto)&&this.store.getSync('grant:google')!==null&&count(this.s,"SELECT count(*) n FROM wake_job WHERE kind='manual'")===2,'arm_reconciliation_not_ready');
  if(res)must(this.validResolved(r,old,fresh),'arm_resolution_mismatch');
  else must(c.paused&&c.hold==='unknown'&&c.hold_job===oldId,'old_unknown_hold_changed');
  return {r,old,fresh,res};
 }
 baseFingerprint(){
  const g=this.gate,c=g.ctrl(),r=g.reconciliation(),old=r?g.job(r.old_id):null,m=r?g.job(r.new_id):null;
  return JSON.stringify(['reconcile-arm-v1',this.c.tag,this.c.floor,c.epoch,c.armed,c.paused,c.hold,c.hold_job,c.covered,g.inflight(),g.unresolved(),count(this.s,unresolvedAuto),this.store.revSync('grant:google'),r?[r.old_id,r.new_id,r.old_row_rev,r.old_journal_rev]:null,old?[old.state,old.rev,this.store.revSync(key(old.id))]:null,m?[m.state,m.rev,this.store.revSync(key(m.id))]:null,!!this.resolution()]);
 }
 stateFingerprint(){return this.baseFingerprint()+'|'+(this.livePending()?.id??'')}
 async verifiedCandidate(oldId,newId){
  this.candidate(oldId,newId);const before=this.baseFingerprint(),oldCipher=this.store.getSync(key(oldId)),newCipher=this.store.getSync(key(newId));
  const [o,n]=await Promise.all([this.vault.open(key(oldId),oldCipher),this.vault.open(key(newId),newCipher)]);
  must(o?.jobId===oldId&&o.manualTest===true&&o.status==='unknown'&&o.code==='transport_after_dispatch'&&n?.jobId===newId&&n.manualTest===true&&n.status==='accepted'&&n.code==='google_message_id_received','arm_journal_not_verified');
  this.candidate(oldId,newId);must(before===this.baseFingerprint()&&oldCipher===this.store.getSync(key(oldId))&&newCipher===this.store.getSync(key(newId)),'arm_journal_changed');
  return {oldCipher,newCipher};
 }
 canPrepare(){try{const r=this.gate.reconciliation();if(!r||this.livePending())return false;this.candidate(r.old_id,r.new_id);return true}catch{return false}}
 status(){const p=this.livePending();return {canReconcileArm:this.canPrepare(),armPending:p?{status:'await_readiness',expires:p.expires}:null,oldUnknownAcknowledged:!!this.resolution()}}
 async prepare(oldId,newId,expected,audit){
  const ciphers=await this.verifiedCandidate(oldId,newId);
  return this.tx(()=>{
   const now=this.now();must(this.stateFingerprint()===expected&&!this.livePending(now),'owner_arm_state_changed');
   this.candidate(oldId,newId);
   must(ciphers.oldCipher===this.store.getSync(key(oldId))&&ciphers.newCipher===this.store.getSync(key(newId))&&[audit?.planId,audit?.binding,audit?.principal,audit?.sessionHash].every(token),'owner_arm_audit_invalid');
   const p={principal:audit.principal,session_hash:audit.sessionHash};must(this.ownerValid(p,now),'owner_session_changed');
   this.s.exec("UPDATE wake_arm_intent SET state='expired',finished=? WHERE state='pending'",now);
   const id=crypto.randomUUID(),fp=this.baseFingerprint(),expires=now+120000;
   this.s.exec("INSERT INTO wake_arm_intent(id,state,old_id,new_id,base_fp,config_tag,floor,plan_id,binding,principal,session_hash,created,expires) VALUES(?,'pending',?,?,?,?,?,?,?,?,?,?,?)",id,oldId,newId,fp,this.c.tag,this.c.floor,audit.planId,audit.binding,audit.principal,audit.sessionHash,now,expires);
   return {status:'await_readiness',jobId:newId};
  })
 }
 issue(auth,body){
  const now=this.now();must(exact(body,['site'])&&body.site===this.c.site,'wrong_site',400);
  return this.tx(()=>{
   this.gate.nonce(auth,now);
   const p=this.livePending(now);if(!p||p.base_fp!==this.baseFingerprint())return {status:'disarmed'};
   this.candidate(p.old_id,p.new_id);
   const old=row(this.s,"SELECT * FROM wake_arm_readiness WHERE intent=? AND used=0 AND expires>? ORDER BY expires DESC LIMIT 1",p.id,now);
   if(old)return {status:'readiness_challenge',challenge:old.challenge,expires:old.expires};
   const ch=crypto.randomUUID(),exp=Math.min(now+20000,p.expires);
   this.s.exec('INSERT INTO wake_arm_readiness(challenge,intent,expires)VALUES(?,?,?)',ch,p.id,exp);
   return {status:'readiness_challenge',challenge:ch,expires:exp};
  })
 }
 async submit(auth,body){
  const proof=await verifyReadiness(body,this.c,this.now());
  return this.tx(()=>{
   const now=this.now();this.gate.nonce(auth,now);const p=this.livePending(now),ch=row(this.s,'SELECT * FROM wake_arm_readiness WHERE challenge=?',proof.challenge);
   must(p&&ch&&!ch.used&&ch.intent===p.id&&ch.expires>=now&&proof.exp>=now&&p.base_fp===this.baseFingerprint(),'stale_arm_readiness');
   const {old,fresh,res}=this.candidate(p.old_id,p.new_id);
   this.s.exec('UPDATE wake_arm_readiness SET used=1 WHERE challenge=?',ch.challenge);
   if(!res)this.s.exec('INSERT INTO wake_manual_resolution VALUES(1,?,?,?,?,?,?,?,?,?,?,?)',old.id,fresh.id,old.rev,this.store.revSync(key(old.id)),fresh.rev,this.store.revSync(key(fresh.id)),this.store.revSync('grant:google'),p.id,this.c.tag,this.c.floor,now);
   const epoch=this.gate.ctrl().epoch+1;
   this.s.exec("UPDATE wake_controls SET armed=1,paused=0,hold=NULL,hold_job=NULL,covered=max(covered,?),epoch=? WHERE id=1",this.c.floor,epoch);
   this.s.exec('INSERT INTO wake_arm_activation VALUES(1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET epoch=excluded.epoch,config_tag=excluded.config_tag,floor=excluded.floor,intent=excluded.intent',epoch,this.c.tag,this.c.floor,p.id);
   this.s.exec("UPDATE wake_arm_intent SET state='consumed',proof_challenge=?,finished=? WHERE id=?",ch.challenge,now,p.id);
   return {status:'armed'};
  })
 }
 activeValid(){
  const a=this.active(),c=this.gate.ctrl(),r=this.gate.reconciliation();
  return !!(c.armed&&this.store.getSync('grant:google')!==null&&sameConfig(a,this.c)&&a.epoch===c.epoch&&r&&this.validResolved(r,this.gate.job(r.old_id),this.gate.job(r.new_id)));
 }
}

