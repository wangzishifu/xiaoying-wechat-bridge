/* Isolated revised gate. No route or provider permission is implied. */
import {UUID,fail,verifyAttestation} from "./protocol.mjs";
const row=(s,q,...a)=>s.exec(q,...a).toArray()[0]??null;
const count=(s,q,...a)=>row(s,q,...a)?.n??0;
const must=(x,code,status=409)=>{if(!x)throw fail(code,status)};
const terminal=new Set(["accepted","unknown","blocked","needs_user"]);
const keys={grant:"grant:google",job:id=>"job:"+id,decision:id=>"decision:"+id};
const choices=new Set(["ALLOW_ONCE","ALLOW_AUDIENCE_ALWAYS","DENY_ONCE","CANCEL"]);
export class IntegratedGate{
 constructor(sql,tx,{config,store,vault,provider,now=Date.now}){
  this.s=sql;this.tx=tx;this.c=config;this.store=store;this.vault=vault;this.provider=provider;this.now=now;
  sql.exec("CREATE TABLE IF NOT EXISTS wake_install(site TEXT PRIMARY KEY);CREATE TABLE IF NOT EXISTS wake_controls(id INTEGER PRIMARY KEY CHECK(id=1),armed INTEGER NOT NULL DEFAULT 0,paused INTEGER NOT NULL DEFAULT 0,hold TEXT,hold_job TEXT,covered INTEGER NOT NULL DEFAULT 0,epoch INTEGER NOT NULL DEFAULT 0);INSERT OR IGNORE INTO wake_controls(id)VALUES(1);CREATE TABLE IF NOT EXISTS wake_nonce(id TEXT PRIMARY KEY,at INTEGER NOT NULL);CREATE TABLE IF NOT EXISTS wake_challenge(id TEXT PRIMARY KEY,phase TEXT NOT NULL,job TEXT,expires INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0);CREATE TABLE IF NOT EXISTS wake_job(id TEXT PRIMARY KEY,kind TEXT NOT NULL,state TEXT NOT NULL,cut INTEGER,head INTEGER,n INTEGER,session TEXT,mode TEXT,prep_epoch INTEGER,permit_until INTEGER,tries INTEGER NOT NULL DEFAULT 0,approval_tries INTEGER NOT NULL DEFAULT 0,next INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,rev INTEGER NOT NULL DEFAULT 0);CREATE TABLE IF NOT EXISTS wake_attempt(id INTEGER PRIMARY KEY AUTOINCREMENT,job TEXT NOT NULL,at INTEGER NOT NULL);");
  sql.exec("CREATE TABLE IF NOT EXISTS wake_manual_reconciliation(id INTEGER PRIMARY KEY CHECK(id=1),old_id TEXT NOT NULL UNIQUE,new_id TEXT NOT NULL UNIQUE,old_row_rev INTEGER NOT NULL,old_journal_rev INTEGER NOT NULL,grant_rev INTEGER NOT NULL,plan_id TEXT NOT NULL,action_binding TEXT NOT NULL,principal TEXT NOT NULL,session_hash TEXT NOT NULL,created INTEGER NOT NULL)");
  tx(()=>{
   const prior=row(sql,"SELECT site FROM wake_install");
   if(!prior)sql.exec("INSERT INTO wake_install VALUES(?)",config.site);
   else must(prior.site===config.site,"site_generation_mismatch",503);
   for(const j of sql.exec("SELECT * FROM wake_job WHERE state IN ('preparing','dispatching')").toArray()){
    if(j.state==="dispatching"){
     this.update(j.id,"unknown");
     this.hold(j.id,"unknown");
    }else if(j.mode==="approve"){
     if(j.kind==="manual"){this.dropDecision(j.id);this.update(j.id,"needs_user");this.hold(j.id,"manual_needs_user");}
     else if(this.store.getSync(keys.decision(j.id))&&j.permit_until>this.now())this.update(j.id,"approval_ready");
     else{this.dropDecision(j.id);this.update(j.id,"needs_user");this.hold(j.id,"needs_user");}
    }else if(j.kind==="manual"&&this.reconciliation()?.new_id===j.id){this.update(j.id,"blocked");this.hold(j.id,"blocked")}else this.update(j.id,j.kind==="manual"?"manual_retry":"await_fresh");
   }
  });
 }
 attachArmCoordinator(manager){
  must(this.c.requireVerifiedArm===true&&manager&&typeof manager.activeValid==="function"&&Number.isSafeInteger(manager.c?.floor)&&manager.c.floor>=0,"arm_manager_unconfigured",503);
  this.armCoordinator=manager;
  // Configuration drift or a legacy armed bit cannot create traffic.
  this.tx(()=>{const c=this.ctrl();if(c.armed&&!manager.activeValid())this.s.exec("UPDATE wake_controls SET armed=0,paused=1,hold='arm_proof_invalid',hold_job=NULL,epoch=epoch+1 WHERE id=1")});
 }
 verifiedIngress(proof){return this.c.requireVerifiedArm!==true||!!(this.armCoordinator?.activeValid()&&(!proof||proof.head>this.armCoordinator.c.floor))}
 ctrl(){return row(this.s,"SELECT * FROM wake_controls WHERE id=1")}
 job(id){return UUID.test(id||"")?row(this.s,"SELECT * FROM wake_job WHERE id=?",id):null}
 update(id,state,next=0){this.s.exec("UPDATE wake_job SET state=?,next=?,rev=rev+1 WHERE id=?",state,next,id)}
 hold(id,reason){this.s.exec("UPDATE wake_controls SET paused=1,hold=?,hold_job=? WHERE id=1",reason,id)}
 clearHold(id){
  const c=this.ctrl();
  if(c.hold_job===id&&["needs_user","manual_needs_user","manual_retry"].includes(c.hold)){
    this.s.exec("UPDATE wake_controls SET paused=0,hold=NULL,hold_job=NULL WHERE id=1");
  }
 }
 dropDecision(id){const k=keys.decision(id),v=this.store.getSync(k);if(v!==null)must(this.store.casSync(k,v,null),"decision_conflict",503)}
 inflight(){return count(this.s,"SELECT count(*) n FROM wake_job WHERE state IN ('preparing','dispatching')")}
 unresolved(){return count(this.s,"SELECT count(*) n FROM wake_job WHERE state IN ('unknown','blocked','needs_user','approval_ready','approval_stale','preparing','dispatching')")}
 latestManual(){return row(this.s,"SELECT * FROM wake_job WHERE kind='manual' ORDER BY created DESC LIMIT 1")}
 reconciliation(){return row(this.s,"SELECT * FROM wake_manual_reconciliation WHERE id=1")}
 reconcileCandidate(oldId){const c=this.ctrl(),m=this.latestManual();must(UUID.test(oldId||"")&&!c.armed&&c.paused&&c.hold==="unknown"&&c.hold_job===oldId&&m?.id===oldId&&m.kind==="manual"&&m.state==="unknown"&&!this.inflight()&&this.unresolved()===1&&count(this.s,"SELECT count(*) n FROM wake_job WHERE kind='manual'")===1&&!this.reconciliation()&&this.store.getSync(keys.grant)!==null&&this.store.getSync(keys.job(oldId))!==null&&this.store.revSync(keys.job(oldId))>0,"distinct_manual_not_available");return m}
 async startReplacementManual(id,oldId,expected,oldCipher,audit){this.tx(()=>{this.checkFingerprint("reconcile_test",id,expected);const old=this.reconcileCandidate(oldId),now=this.now();must(UUID.test(id||"")&&id!==oldId&&!this.job(id)&&this.store.revSync(keys.job(id))===0&&this.store.revSync(keys.decision(id))===0&&this.store.getSync(keys.job(oldId))===oldCipher,"distinct_manual_state_changed");must(audit&&[audit.planId,audit.binding,audit.principal,audit.sessionHash].every(x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/.test(x)),"invalid_reconcile_audit",503);must(!this.throttled(now),"manual_test_rate_limit",429);this.s.exec("INSERT INTO wake_manual_reconciliation VALUES(1,?,?,?,?,?,?,?,?,?,?)",oldId,id,old.rev,this.store.revSync(keys.job(oldId)),this.store.revSync(keys.grant),audit.planId,audit.binding,audit.principal,audit.sessionHash,now);this.s.exec("INSERT INTO wake_job(id,kind,state,created)VALUES(?,'manual','manual_retry',?)",id,now);this.s.exec("UPDATE wake_controls SET paused=1,hold='replacement_manual',hold_job=?,epoch=epoch+1 WHERE id=1",id);this.prepare(this.job(id),"test",now,now+120000)});return this.dispatch(id,null)}
 stateFingerprint(kind,jobId=null){
  const c=this.ctrl(),j=this.job(jobId),m=this.latestManual();
  if(kind==='reconcile_test')return JSON.stringify([kind,c.epoch,c.armed,c.paused,c.hold,c.hold_job,c.covered,this.store.revSync(keys.grant),this.inflight(),this.unresolved(),m?[m.id,m.state,m.rev,this.store.revSync(keys.job(m.id))]:null,!!this.reconciliation(),count(this.s,"SELECT count(*) n FROM wake_job WHERE kind='manual'"),j?[j.id,j.state,j.rev]:null,jobId?this.store.revSync(keys.job(jobId)):0,jobId?this.store.revSync(keys.decision(jobId)):0]);
  // Monotonic DB revisions, grant revision, state and global provider lease.
  return JSON.stringify([kind,c.epoch,c.armed,c.paused,c.hold,c.hold_job,c.covered,this.store.revSync(keys.grant),this.inflight(),this.unresolved(),
    m?[m.id,m.state,m.rev]:null,j?[j.id,j.kind,j.state,j.rev,this.store.revSync(keys.job(j.id)),this.store.revSync(keys.decision(j.id))]:null]);
 }
 checkFingerprint(kind,id,expected){must(typeof expected==="string"&&this.stateFingerprint(kind,id)===expected,"owner_action_state_changed")}
 status(){
  const c=this.ctrl(),m=this.latestManual(),r=this.reconciliation();
  const p=row(this.s,"SELECT id,kind FROM wake_job WHERE state='needs_user' ORDER BY created LIMIT 1");
  return {armed:!!c.armed,paused:!!c.paused,hold:c.hold??null,grantConfigured:this.store.getSync(keys.grant)!==null,
    manualTest:m?{jobId:m.id,state:m.state}:null,reconciliation:r?{oldJobId:r.old_id,newJobId:r.new_id}:null,pendingApproval:p?{jobId:p.id,kind:p.kind}:null};
 }
 nonce(auth,now){
  must(typeof auth?.nonce==="string"&&Number.isSafeInteger(auth.ts)&&Math.abs(auth.ts-now)<=30000&&!row(this.s,"SELECT id FROM wake_nonce WHERE id=?",auth.nonce),"stale_or_replayed_gateway_request");
  this.s.exec("DELETE FROM wake_nonce WHERE at<?",now-86400000);
  must(count(this.s,"SELECT count(*) n FROM wake_nonce WHERE at>?",now-60000)<120&&count(this.s,"SELECT count(*) n FROM wake_nonce")<2000,"gateway_rate_limit",429);
  this.s.exec("INSERT INTO wake_nonce VALUES(?,?)",auth.nonce,now);
  this.s.exec("DELETE FROM wake_challenge WHERE expires<?",now-60000);
  this.s.exec("DELETE FROM wake_attempt WHERE at<?",now-86400000);
 }
 challenge(phase,job,now){
  const id=crypto.randomUUID();this.s.exec("INSERT INTO wake_challenge(id,phase,job,expires)VALUES(?,?,?,?)",id,phase,job,now+20000);return {challenge:id,expires:now+20000};
 }
 throttled(now,job=null){
  if(this.inflight())return "in_flight";
  if(count(this.s,"SELECT count(*) n FROM wake_attempt WHERE at>?",now-86400000)>=10)return "daily_limit";
  const last=row(this.s,"SELECT max(at) n FROM wake_attempt")?.n;
  if(last!==null&&last!==undefined&&now-last<15000)return "cooldown";
  if(job&&job.next>now)return "cooldown";
  return null;
 }
 approvalCurrent(j,c,now){
  return !!j&&j.kind==="auto"&&j.state==="approval_ready"&&c.armed&&c.paused&&c.hold==="needs_user"&&c.hold_job===j.id&&j.permit_until>now&&
   this.store.getSync(keys.decision(j.id))!==null;
 }
 issue(auth,body){
  const now=this.now();must(body?.site===this.c.site,"wrong_site",400);
  return this.tx(()=>{
   this.nonce(auth,now);const c=this.ctrl();
   if(!c.armed||!this.verifiedIngress())return {status:"disarmed"};
   if(c.paused){
    const j=this.job(c.hold_job);
    if(j?.state==="approval_ready"&&j.permit_until<=now){this.dropDecision(j.id);this.update(j.id,"needs_user");return {status:"held"}}
    if(!this.approvalCurrent(j,c,now))return {status:"held"};
    const denied=this.throttled(now,j);if(denied)return {status:denied};
    return {status:"challenge",jobId:j.id,...this.challenge("approval_dispatch",j.id,now)};
   }
   const denied=this.throttled(now);if(denied)return {status:denied};
   return {status:"challenge",...this.challenge("offer",null,now)};
  });
 }
 matchProof(j,p){return j&&j.kind==="auto"&&j.session===p.session&&j.cut===p.tail&&j.head===p.head&&j.n===p.count}
 prepare(j,mode,now,until){
  const c=this.ctrl(),column=mode==="approve"?"approval_tries":"tries";
  must(["tries","approval_tries"].includes(column),"bad_attempt_counter",503);
  this.s.exec("UPDATE wake_job SET state='preparing',mode=?,prep_epoch=?,permit_until=?,"+column+"="+column+"+1,rev=rev+1 WHERE id=?",mode,c.epoch,until,j.id);
  this.s.exec("INSERT INTO wake_attempt(job,at)VALUES(?,?)",j.id,now);
 }
 async submit(auth,body){
  const proof=await verifyAttestation(body,this.c,this.now()),now=this.now();
  const plan=this.tx(()=>{
   this.nonce(auth,now);
   const ch=row(this.s,"SELECT * FROM wake_challenge WHERE id=?",proof.challenge);
   must(ch&&!ch.used&&ch.expires>=now&&proof.exp>=now,"expired_or_used_challenge");
   this.s.exec("UPDATE wake_challenge SET used=1 WHERE id=?",ch.id);
   const c=this.ctrl();if(!c.armed||!this.verifiedIngress(proof))return {status:"disarmed"};
   const j0=this.job(ch.job);
   if(ch.phase==="approval_dispatch"){
    if(!this.approvalCurrent(j0,c,now))return {status:"held"};
    if(!this.matchProof(j0,proof)){this.dropDecision(j0.id);this.update(j0.id,"approval_stale");this.hold(j0.id,"approval_stale");return {status:"held"}}
    const denied=this.throttled(now,j0);if(denied)return {status:denied};
    if(j0.approval_tries>=3){this.dropDecision(j0.id);this.update(j0.id,"needs_user");return {status:"held"}}
    this.prepare(j0,"approve",now,j0.permit_until);
    return {status:"prepare",jobId:j0.id,proof};
   }
   if(c.paused)return {status:"held"};
   const denied=this.throttled(now,j0);if(denied)return {status:denied};
   if(proof.tail<=c.covered)return {status:"covered"};
   if(ch.phase==="offer"){
    let j=row(this.s,"SELECT * FROM wake_job WHERE kind='auto' AND state IN ('ready','await_fresh') LIMIT 1");
    if(j&&proof.tail<j.cut)return {status:"stale"};
    if(j)this.s.exec("UPDATE wake_job SET cut=?,head=?,n=?,session=?,rev=rev+1 WHERE id=?",proof.tail,proof.head,proof.count,proof.session,j.id);
    else{j={id:crypto.randomUUID()};this.s.exec("INSERT INTO wake_job(id,kind,state,cut,head,n,session,created)VALUES(?,'auto','ready',?,?,?,?,?)",j.id,proof.tail,proof.head,proof.count,proof.session,now)}
    return {status:"await_dispatch",jobId:j.id,...this.challenge("dispatch",j.id,now)};
   }
   must(ch.phase==="dispatch","bad_challenge");
   if(!j0||!["ready","await_fresh"].includes(j0.state)||!this.matchProof(j0,proof))return {status:"stale_or_wait"};
   if(j0.tries>=3){this.update(j0.id,"blocked");this.hold(j0.id,"blocked");return {status:"held"}}
   this.prepare(j0,"notify",now,proof.exp);return {status:"prepare",jobId:j0.id,proof};
  });
  return plan.status==="prepare"?this.dispatch(plan.jobId,plan.proof):plan;
 }
 // Only owner service after genuine bound, single-use owner action:
 manualCandidate(){
  const c=this.ctrl(),m=this.latestManual();
  must(!c.armed&&!this.inflight()&&!this.unresolved()&&this.store.getSync(keys.grant)!==null,"manual_test_not_available");
  must(!m||m.state==="manual_retry","manual_test_already_exists");
  return m?.id??null;
 }
 async startManual(id,expected){
  this.tx(()=>{
   this.checkFingerprint("test",id,expected);
   const existing=this.manualCandidate(),now=this.now();
   must(!this.throttled(now,existing?this.job(existing):null),"manual_test_rate_limit",429);
   must(UUID.test(id)&&(!existing||existing===id),"invalid_manual_test");
   if(!existing)this.s.exec("INSERT INTO wake_job(id,kind,state,created)VALUES(?,'manual','manual_retry',?)",id,now);
   const j=this.job(id);must(j?.kind==="manual"&&j.state==="manual_retry"&&j.tries<3,"manual_test_not_available");
   this.prepare(j,"test",now,now+120000);
  });
  return this.dispatch(id,null);
 }
 // Owner decision consumed by cloud-auth + fresh action passkey before entering.
 async installDecision({jobId,choice,expected,jobCipher}){
  must(UUID.test(jobId)&&choices.has(choice),"invalid_owner_decision");
  const original=this.job(jobId),expires=this.now()+120000;
  must(original?.state==="needs_user"&&!(original.kind==="manual"&&choice==="ALLOW_AUDIENCE_ALWAYS"),"invalid_owner_decision");
  const dKey=keys.decision(jobId),sealed=await this.vault.seal(dKey,{jobId,choice,kind:original.kind,jobRev:this.store.revSync(keys.job(jobId)),expires});
  const result=this.tx(()=>{
   this.checkFingerprint("approve",jobId,expected);
   const c=this.ctrl(),j=this.job(jobId),now=this.now();
   must(j?.state==="needs_user"&&j.kind===original.kind&&this.store.getSync(keys.job(jobId))===jobCipher&&this.store.getSync(dKey)===null&&!this.inflight(),"owner_decision_stale");
   must(c.hold_job===jobId&&c.paused&&(j.kind==="manual"?(!c.armed&&c.hold==="manual_needs_user"):(c.armed&&c.hold==="needs_user")),"owner_decision_not_allowed");
   if(j.kind==="manual")must(!this.throttled(now),"manual_approval_rate_limit",429);
   must(this.store.casSync(dKey,null,sealed),"decision_conflict");
   this.s.exec("UPDATE wake_job SET state='approval_ready',permit_until=?,approval_tries=0,next=0,rev=rev+1 WHERE id=?",expires,jobId);
   if(j.kind==="auto")return {status:"await_fresh",jobId};
   this.prepare(j,"approve",now,expires);
   return {status:"prepare",jobId};
  });
  return result.status==="prepare"?this.dispatch(jobId,null):result;
 }
 arm(id,expected){
  must(this.c.requireVerifiedArm!==true,"verified_arm_action_required");
  return this.tx(()=>{
   this.checkFingerprint("arm",id,expected);const c=this.ctrl(),j=this.job(id);
   must(!c.armed&&j?.kind==="manual"&&j.state==="accepted"&&!this.unresolved()&&this.store.getSync(keys.grant)!==null,"arm_not_permitted");
   this.s.exec("UPDATE wake_controls SET armed=1,paused=0,hold=NULL,hold_job=NULL,epoch=epoch+1 WHERE id=1");return {status:"armed"};
  });
 }
 disarm(expected){return this.tx(()=>{this.checkFingerprint("disarm",null,expected);this.s.exec("UPDATE wake_controls SET armed=0,paused=1,hold='owner_disarmed',hold_job=NULL,epoch=epoch+1 WHERE id=1");return {status:"disarmed"}})}
 async dispatch(id,proof){
  let crossed=false,decisionCipher=null,choice;
  const start=this.job(id);must(start?.state==="preparing","missing_preparation",503);
  const mode=start.mode;
  if(mode==="approve"){
   try{
    decisionCipher=await this.store.get(keys.decision(id));must(decisionCipher!==null,"missing_decision");
    const d=await this.vault.open(keys.decision(id),decisionCipher);
    must(d.jobId===id&&d.kind===start.kind&&d.expires>this.now()&&d.jobRev===this.store.revSync(keys.job(id))&&choices.has(d.choice)&&!(start.kind==="manual"&&d.choice==="ALLOW_AUDIENCE_ALWAYS"),"invalid_decision");
    choice=d.choice;
   }catch{return this.finish(id,{status:"blocked",final:null},false)}
  }
  const beforeDispatch=ticket=>{
   const committed=this.tx(()=>{
    const j=this.job(id),c=this.ctrl(),now=this.now();
    if(crossed||j?.state!=="preparing"||j.prep_epoch!==c.epoch||j.permit_until<now||
      ticket?.key!==keys.job(id)||this.store.getSync(keys.grant)!==ticket.grantCipher||ticket.grantCipher===null)return false;
    if(j.kind==="auto"){
     if(!proof||!this.matchProof(j,proof)||now>proof.exp||!c.armed||!this.verifiedIngress(proof))return false;
     if(mode==="notify"&&c.paused)return false;
     if(mode==="approve"&&(!c.paused||c.hold!=="needs_user"||c.hold_job!==id))return false;
    }else{
     if(c.armed||proof!==null)return false;
     if(mode==="approve"&&(!c.paused||c.hold!=="manual_needs_user"||c.hold_job!==id))return false;
     if(mode==="test"&&c.hold_job&&c.hold_job!==id)return false;
    }
    if(mode==="approve"&&(!decisionCipher||this.store.getSync(keys.decision(id))!==decisionCipher))return false;
    if(!this.store.casSync(ticket.key,ticket.expected,ticket.sealed))return false;
    if(mode==="approve")must(this.store.casSync(keys.decision(id),decisionCipher,null),"decision_consume_conflict",503);
    this.update(id,"dispatching");return true;
   });
   if(committed)crossed=true;return committed;
  };
  let r={status:"unknown",final:null};
  try{r=await this.provider({jobId:id,mode,choice,beforeDispatch,manualConfirmed:start.kind==="manual"&&mode==="test"})}
  catch{}
  return this.finish(id,r,crossed);
 }
 finish(id,r,crossed){
  return this.tx(()=>{
   const j=this.job(id),c=this.ctrl(),now=this.now();
   must(j&&["preparing","dispatching"].includes(j.state),"lost_dispatch_state",503);
   let state="unknown",next=0,validFinal=false;
   if(r?.final&&r.final.key===keys.job(id)){
    validFinal=this.store.casSync(r.final.key,r.final.expected,r.final.sealed);
    if(!validFinal)r={status:"unknown",final:null};
   }
   if(crossed&&j.state==="dispatching"&&validFinal&&terminal.has(r.status))state=r.status;
   else if(!crossed&&j.state==="preparing"){
    if(r?.status==="blocked")state="blocked";
    else if(["await_fresh","pre_dispatch_retryable"].includes(r?.status)){
     if(j.mode==="approve"){
      if(j.kind==="manual"){this.dropDecision(id);state="needs_user"}
      else if(j.permit_until>now&&this.store.getSync(keys.decision(id))&&j.approval_tries<3){state="approval_ready";next=now+15000}
      else{this.dropDecision(id);state="needs_user"}
     }else if(j.kind==="manual"&&this.reconciliation()?.new_id===id)state="blocked";else if(j.tries<3){state=j.kind==="manual"?"manual_retry":"await_fresh";next=now+Math.min(120000,15000*2**(j.tries-1))}
     else state="blocked";
    }
   }
   this.update(id,state,next);
   if(state==="accepted"){
    if(j.kind==="auto")this.s.exec("UPDATE wake_controls SET covered=max(covered,?) WHERE id=1",j.cut);
    const audit=this.reconciliation();if(audit?.new_id===id){must(this.job(audit.old_id)?.state==="unknown","reconcile_old_state_changed",503);this.hold(audit.old_id,"unknown")}else this.clearHold(id);
   }else if(state==="needs_user"){
    this.dropDecision(id);
    this.s.exec("UPDATE wake_job SET approval_tries=0 WHERE id=?",id);
    this.hold(id,j.kind==="manual"?"manual_needs_user":"needs_user");
   }else if(state==="unknown"||state==="blocked"){
    this.dropDecision(id);this.hold(id,state);
   }else if(state==="manual_retry")this.hold(id,"manual_retry");
   return {status:state,jobId:id};
  });
 }
}
