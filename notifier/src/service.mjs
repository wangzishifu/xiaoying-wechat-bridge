/* Owner plan/action service. Must be constructed inside the private Notifier DO.
   Nothing here trusts gateway/HTTP-supplied authority flags. */
import {args,uuid,SCOPE,NOTICE_VERSION,EXAMPLE_JOB_ID} from "./core.mjs";
import {exact,fail} from "./protocol.mjs";
import {digest,beginOAuth,finishOAuth,issueApprovalView,approvalActionBinding,consumeApprovalDecision} from "./cloud-auth.mjs";
const must=(v,code,status=409)=>{if(!v)throw fail(code,status)};
const random=()=>btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
const token=x=>typeof x==="string"&&/^[A-Za-z0-9_-]{43}$/.test(x);
const choices=new Set(["ALLOW_ONCE","ALLOW_AUDIENCE_ALWAYS","DENY_ONCE","CANCEL"]);
const same=(rec,c)=>rec.principal===c.principal&&rec.sessionHash===c.sessionHash;
const actionFor={oauth:"oauth:start",test:"owner:test",reconcile_test:"owner:test",reconcile_arm:"owner:arm",arm:"owner:arm",disarm:"owner:disarm",approve:"approval:commit"};
export async function createService({gate,store,vault,config,authority,sql,tx,fetchImpl=globalThis.fetch,enabled=false,sendAllowed=false,armAllowed=sendAllowed,allowDistinctManual=false,armCoordinator=null,now=Date.now}){
 sql.exec("CREATE TABLE IF NOT EXISTS wake_owner_plan(id TEXT PRIMARY KEY,binding TEXT NOT NULL UNIQUE,action TEXT NOT NULL,kind TEXT NOT NULL,job TEXT,gatefp TEXT NOT NULL,expires INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0)");
 const outboundKinds=new Set(["test","approve","arm","reconcile_test","reconcile_arm"]); const canAct=k=>k==="reconcile_arm"?!!armCoordinator&&sendAllowed===true&&armAllowed===true:k==="reconcile_test"?allowDistinctManual===true&&sendAllowed===true&&armAllowed===false:k==="arm"?!armCoordinator&&sendAllowed===true&&armAllowed===true:!outboundKinds.has(k)||sendAllowed===true; const requireSend=k=>must(canAct(k),"sender_setup_only",409);
 const deploymentFingerprint=await digest(JSON.stringify({clientId:config.clientId,owner:config.ownerEmail,callback:config.redirectUri,scope:SCOPE,sendAllowed,armAllowed,allowDistinctManual,armConfigTag:armCoordinator?.c.tag??null,notice:args("00000000-0000-0000-0000-000000000000")}));
 const planRow=id=>sql.exec("SELECT * FROM wake_owner_plan WHERE id=?",id).toArray()[0]??null;
 const byBinding=b=>sql.exec("SELECT * FROM wake_owner_plan WHERE binding=?",b).toArray()[0]??null;
 sql.exec("CREATE TABLE IF NOT EXISTS owner_oauth_diag(id INTEGER PRIMARY KEY CHECK(id=1),principal TEXT NOT NULL,session_hash TEXT NOT NULL,attempt TEXT NOT NULL,code TEXT NOT NULL,expires INTEGER NOT NULL)");
 const allowedManualCodes=new Set(["transport_after_dispatch","google_rpc_error","unexpected_google_result","google_tool_error","unverified_google_receipt","unexpected_form_after_denial","unexpected_success_after_denial","google_auth_or_policy_denied","unsupported_google_form","google_form","google_message_id_received","google_or_user_denied","google_form_expired","pre_dispatch_auth_error","google_rpc_elicitation_unsupported","google_rpc_invalid_params","google_rpc_method_not_found","google_redirect_rejected","google_http_4xx","google_http_5xx","http_after_dispatch","empty_response","response_limit","no_matching_rpc_response"]);
 const manualInfo=async m=>{if(!m)return null;let code="no_dispatch_journal";try{const j=gate.job(m.jobId),key="job:"+m.jobId,cipher=store.getSync(key),rev=store.revSync(key);if(cipher===null&&rev!==0)code="journal_missing_or_removed";if(cipher!==null){const r=await vault.open(key,cipher),current=gate.latestManual();code=r?.jobId!==m.jobId||r.manualTest!==true||current?.id!==m.jobId||current?.rev!==j?.rev||store.revSync(key)!==rev||store.getSync(key)!==cipher?"journal_mismatch":r.status==="dispatching"?"dispatch_boundary_no_receipt":allowedManualCodes.has(r.code)?r.code:"unclassified_journal_status";}}catch{code="journal_unavailable"}return {...m,code}};
 const diagnostic=principal=>{const d=sql.exec("SELECT code,expires FROM owner_oauth_diag WHERE id=1 AND principal=?",principal).toArray()[0];return d?.code==="oauth_pending"&&d.expires<=now()?"oauth_session_or_state":d?.code??null};
 const saveDiagnostic=v=>tx(()=>{if(v.status==="oauth_pending")sql.exec("INSERT INTO owner_oauth_diag VALUES(1,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET principal=excluded.principal,session_hash=excluded.session_hash,attempt=excluded.attempt,code=excluded.code,expires=excluded.expires",v.principal,v.sessionHash,v.attempt,v.status,v.expires);else sql.exec("UPDATE owner_oauth_diag SET code=? WHERE id=1 AND principal=? AND session_hash=? AND attempt=?",v.status==="oauth_failed"?oauthCode(v.error):v.status,v.principal,v.sessionHash,v.attempt)});
 const oauthCode=e=>{const c=e?.code??e?.safeCode; if(["oauth_state_already_used_or_missing","oauth_state_or_session_invalid","oauth_attempt_already_used","invalid_oauth_callback","invalid_oauth_state","invalid_oauth_code"].includes(c))return "oauth_session_or_state"; if(["google_authorization_transport_failure","google_token_transport_failure","google_identity_transport_failure","google_authorization_redirect_rejected","google_authorization_temporary_failure"].includes(c))return c; if(["google_token_invalid_client","google_token_invalid_grant","google_token_invalid_scope","google_token_unauthorized_client","google_token_access_denied","google_authorization_rejected","scope_not_minimal","invalid_google_token","missing_offline_refresh_token","google_account_mismatch","existing_grant_not_overwritten","vault_authentication_failed","grant_already_exists"].includes(c))return c;return "oauth_other_failure"};
 const ensure=()=>must(enabled===true,"admin_disabled",404);
 const current=(kind,id)=>kind==="reconcile_arm"&&armCoordinator?armCoordinator.stateFingerprint():gate.stateFingerprint(kind,id);
 const fingerprint=(action,binding)=>{
  if(!enabled||!token(binding))return null;
  const p=byBinding(binding);
  if(!p||p.used||p.action!==action||p.expires<=now()||!canAct(p.kind))return null;
  return deploymentFingerprint+"|"+current(p.kind,p.job??null);
 };
 async function owner(req,action,binding="",proof){
  ensure();return authority.authenticate({request:req,...(proof?{proof}:{})},action,binding);
 }
 async function ownerRead(req,action){return authority.require(await owner(req,action),action)}
 function currentTest(){
  const id=gate.manualCandidate();return id??crypto.randomUUID();
 }
 async function loadRecord(key){
  const encrypted=await store.get(key);must(encrypted!==null,"owner_record_missing");
  return {encrypted,record:await vault.open(key,encrypted)}
 }
 async function verifiedOldUnknown(oldId){const j=gate.reconcileCandidate(oldId),key='job:'+oldId,cipher=store.getSync(key),rev=store.revSync(key);const v=await vault.open(key,cipher);must(v?.jobId===oldId&&v.manualTest===true&&v.status==='unknown'&&v.code==='transport_after_dispatch'&&gate.reconcileCandidate(oldId).rev===j.rev&&store.revSync(key)===rev&&store.getSync(key)===cipher,'old_manual_journal_not_verified');return cipher}
 async function preview(req,input){
  const c=await ownerRead(req,"owner:preview");
  must(input&&["oauth","test","arm","disarm","reconcile_test","reconcile_arm"].includes(input.kind),"invalid_preview",400);
  let kind=input.kind,jobId=null,oldJobId=null,notice=null,confirmed=false;requireSend(kind);
  if(kind==="arm"){
   must(exact(input,["kind","jobId","confirmed"])&&uuid(input.jobId)&&input.confirmed===true,"invalid_arm_preview",400);
   jobId=input.jobId;confirmed=true;const s=gate.status();
   must(!s.armed&&s.manualTest?.jobId===jobId&&s.manualTest.state==="accepted"&&s.grantConfigured,"arm_not_permitted");
  }else if(kind==="reconcile_arm"){
   must(exact(input,["kind","oldJobId","jobId","confirmed"])&&uuid(input.oldJobId)&&uuid(input.jobId)&&input.oldJobId!==input.jobId&&input.confirmed===true&&armCoordinator.canPrepare(),"verified_arm_confirmation_required",400);
   oldJobId=input.oldJobId;jobId=input.jobId;confirmed=true;await armCoordinator.verifiedCandidate(oldJobId,jobId);
  }else if(kind==='reconcile_test'){must(exact(input,['kind','oldJobId','confirmed'])&&uuid(input.oldJobId)&&input.confirmed===true,'distinct_manual_confirmation_required',400);oldJobId=input.oldJobId;await verifiedOldUnknown(oldJobId);jobId=crypto.randomUUID();notice=args(jobId);confirmed=true;
  }else{
   must(exact(input,["kind"]),"invalid_preview",400);
   if(kind==="oauth")must(!gate.status().grantConfigured,"existing_grant_not_overwritten");
   if(kind==="test"){jobId=currentTest();notice=args(jobId);}
  }
  const previewId=random(),key="preview:"+previewId,expires=now()+180000,gatefp=current(kind,jobId);
 const p={kind,jobId,oldJobId,confirmed,principal:c.principal,sessionHash:c.sessionHash,expires,gatefp,deploymentFingerprint};
  must(await store.putIfAbsent(key,await vault.seal(key,p)),"preview_collision");
  return {previewId,kind,...(jobId?{jobId}:{}),...(oldJobId?{oldJobId}:{}),...(kind==="reconcile_arm"?{cutoverFloor:armCoordinator.c.floor,futureNotice:args(EXAMPLE_JOB_ID)}:{}),...(notice?{notice}:{}),expires};
 }
 async function plan(req,input){
  const c=await ownerRead(req,"owner:plan");
  let kind,jobId=null,oldJobId=null,nonce=null,choice=null,confirmed=false,gatefp;
  if(exact(input,["previewId","confirm"])){
   must(token(input.previewId)&&input.confirm===true,"owner_preview_confirmation_required",400);
   const key="preview:"+input.previewId,{encrypted,record:p}=await loadRecord(key);
   must(same(p,c)&&p.expires>now()&&p.deploymentFingerprint===deploymentFingerprint&&current(p.kind,p.jobId)===p.gatefp,"owner_preview_stale");
   requireSend(p.kind);must(await store.compareDelete(key,encrypted),"owner_preview_used");
   ({kind,jobId,oldJobId=null,confirmed,gatefp}=p);
  }else if(exact(input,["jobId","nonce","choice"])){
   must(uuid(input.jobId)&&token(input.nonce)&&choices.has(input.choice),"invalid_approval_plan",400);
   kind="approve";requireSend(kind);jobId=input.jobId;nonce=input.nonce;choice=input.choice;
   const j=gate.job(jobId);
   must(j?.state==="needs_user"&&!(j.kind==="manual"&&choice==="ALLOW_AUDIENCE_ALWAYS"),"owner_approval_not_available");
   const {record:job}=await loadRecord("job:"+jobId);
   const {record:a}=await loadRecord("approval:"+await digest(nonce));
   const hash=await digest(JSON.stringify({jobId,arguments:args(jobId),requestState:job.form.requestState}));
   must(job.status==="needs_user"&&job.noticeVersion===NOTICE_VERSION&&job.form.expires>now()&&a.ownerPrincipal===c.principal&&a.ownerSessionHash===c.sessionHash&&
     a.jobId===jobId&&a.expires>now()&&a.formHash===hash&&(choice==="CANCEL"||a.choices.includes(choice)&&job.form.choices.some(x=>x.value===choice)),"owner_approval_nonce_invalid");
   gatefp=current(kind,jobId);
  }else throw fail("invalid_owner_plan",400);
  const action=actionFor[kind],planId=random(),expires=now()+90000;
  must(action&&typeof gatefp==="string","invalid_owner_plan",400);
  const binding=kind==="approve"?await approvalActionBinding(jobId,nonce,choice):
    await digest(JSON.stringify({action,planId,kind,jobId,oldJobId,confirmed,gatefp,deploymentFingerprint,notice:["test","reconcile_test"].includes(kind)?args(jobId):null}));
  const key="plan:"+planId,rec={kind,jobId,oldJobId,nonce,choice,confirmed,gatefp,action,binding,principal:c.principal,sessionHash:c.sessionHash,expires,deploymentFingerprint};
  const cipher=await vault.seal(key,rec);
  tx(()=>{
   must(current(kind,jobId)===gatefp&&!byBinding(binding),"owner_plan_stale");
   must(store.casSync(key,null,cipher),"owner_plan_collision");
   sql.exec("INSERT INTO wake_owner_plan(id,binding,action,kind,job,gatefp,expires)VALUES(?,?,?,?,?,?,?)",planId,binding,action,kind,jobId,gatefp,expires);
  });
  // action/binding only to trusted router's admin.startAction, not client JSON.
  return {planId,action,binding};
 }
 async function commit(req,input,proof){
  ensure();must(exact(input,["planId"])&&token(input.planId)&&exact(proof,["challengeId","response"]),"invalid_owner_commit",400);
  const p=planRow(input.planId),key="plan:"+input.planId;if(p)requireSend(p.kind);
  must(p&&!p.used&&p.expires>now()&&fingerprint(p.action,p.binding)===deploymentFingerprint+"|"+p.gatefp,"owner_plan_stale");
  const {encrypted,record:r}=await loadRecord(key);
  must(r.binding===p.binding&&r.action===p.action&&r.kind===p.kind&&r.jobId===p.job&&r.expires>now()&&r.deploymentFingerprint===deploymentFingerprint,"owner_plan_corrupt");
  const context=await owner(req,r.action,r.binding,proof),c=authority.check(context,r.action,r.binding);
  must(same(r,c),"owner_plan_session_mismatch");
  tx(()=>{
   const fresh=planRow(input.planId);
   must(fresh&&!fresh.used&&fresh.expires>now()&&current(r.kind,r.jobId)===r.gatefp&&store.getSync(key)===encrypted,"owner_plan_stale");
   must(store.casSync(key,encrypted,null),"owner_plan_used");
   sql.exec("UPDATE wake_owner_plan SET used=1 WHERE id=?",input.planId);
  });
  if(r.kind==="oauth"){
   const q=await beginOAuth({config,authority,context,store,vault,binding:r.binding,onDiagnostic:saveDiagnostic});
   return {status:"oauth_redirect",authorizationUrl:q.authorizationUrl};
  }
  if(r.kind==="approve"){
   const j=gate.job(r.jobId),{encrypted:jobCipher,record:job}=await loadRecord("job:"+r.jobId);
   must(j?.state==="needs_user"&&job.noticeVersion===NOTICE_VERSION&&!(j.kind==="manual"&&r.choice==="ALLOW_AUDIENCE_ALWAYS"),"owner_approval_not_available");
   const decision=await consumeApprovalDecision({authority,context,store,vault,jobId:r.jobId,job,nonce:r.nonce,choice:r.choice});
   return gate.installDecision({jobId:decision.jobId,choice:decision.choice,expected:r.gatefp,jobCipher});
  }
  authority.require(context,r.action,r.binding);
  if(r.kind==="test")return gate.startManual(r.jobId,r.gatefp);
  if(r.kind==='reconcile_test'){must(r.confirmed===true&&uuid(r.oldJobId)&&uuid(r.jobId)&&r.oldJobId!==r.jobId,'distinct_manual_confirmation_required');const oldCipher=await verifiedOldUnknown(r.oldJobId);return gate.startReplacementManual(r.jobId,r.oldJobId,r.gatefp,oldCipher,{planId:input.planId,binding:r.binding,principal:c.principal,sessionHash:c.sessionHash});}
  if(r.kind==="reconcile_arm"){must(r.confirmed===true&&uuid(r.oldJobId)&&uuid(r.jobId)&&r.oldJobId!==r.jobId,"verified_arm_confirmation_required");return armCoordinator.prepare(r.oldJobId,r.jobId,r.gatefp,{planId:input.planId,binding:r.binding,principal:c.principal,sessionHash:c.sessionHash});}
  if(r.kind==="arm"){must(r.confirmed===true,"wake_confirmation_required");return gate.arm(r.jobId,r.gatefp);}
  if(r.kind==="disarm")return gate.disarm(r.gatefp);
  throw fail("invalid_owner_action",400);
 }
 async function present(req,input){
  requireSend("approve");
  must(exact(input,["jobId"])&&uuid(input.jobId),"invalid_approval_view",400);
  const context=await owner(req,"approval:present"),j=gate.job(input.jobId);
  must(j?.state==="needs_user","owner_approval_not_available");
  const {record:job}=await loadRecord("job:"+input.jobId);
  must(job.noticeVersion===NOTICE_VERSION,"owner_approval_notice_changed");
  return issueApprovalView({authority,context,store,vault,jobId:input.jobId,job,allowAudience:j.kind==="auto"});
 }
 async function callback(req){
  // Unauthenticated callbacks cannot write a diagnostic. Keep callback URL and provider payload private.
  const context=await owner(req,"oauth:callback");
  return finishOAuth({config,authority,context,store,vault,callbackUrl:req.url,fetchImpl,onDiagnostic:saveDiagnostic})
 }
 return Object.freeze({fingerprint,preview,plan,commit,present,callback,status:async req=>{const c=await ownerRead(req,"owner:status");const s=gate.status(),manualTest=await manualInfo(s.manualTest);let canReconcileTest=false;if(canAct("reconcile_test")&&manualTest?.state==="unknown"&&manualTest.code==="transport_after_dispatch"){try{gate.reconcileCandidate(manualTest.jobId);canReconcileTest=true}catch{}}return {...s,manualTest,canReconcileTest,...(armCoordinator?armCoordinator.status():{}),oauthDiagnostic:diagnostic(c.principal),sendAllowed,canArm:!armCoordinator&&sendAllowed&&armAllowed&&!s.armed&&s.grantConfigured&&s.manualTest?.state==="accepted"&&!gate.unresolved()&&!gate.inflight()}}});
}
