/* Cloudflare-compatible auth/vault primitives for the fixed Gmail MCP notifier.
   No Node imports, no public routing, no live calls until the owner explicitly configures it.
   Caller MUST implement and verify owner-only auth/passkeys, CSRF, attestation and DO leases. */
import {args,uuid,SCOPE,SafeError,verifyScope,verifyIdentity,ownerAddress,clean} from "./core.mjs";
const AUTH="https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN="https://oauth2.googleapis.com/token";
const INFO="https://openidconnect.googleapis.com/v1/userinfo";
const AAD_PREFIX="xiaoying-cloud-notifier:v1:";
const GRANT_KEY="grant:google";
const FORM_CHOICES=new Set(["ALLOW_ONCE","ALLOW_AUDIENCE_ALWAYS","DENY_ONCE","CANCEL"]);
const MAX=262144, enc=new TextEncoder(), dec=new TextDecoder("utf-8",{fatal:true});
const must=(v,code)=>{if(!v)throw new SafeError(code)};
const retryable=code=>new SafeError(code,"pre_dispatch_retryable");
const isObj=x=>!!x&&typeof x==="object"&&!Array.isArray(x);
function b64url(b){
 let s="";for(const x of b)s+=String.fromCharCode(x);
 return btoa(s).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
}
function bytes(s,max=MAX){
 must(typeof s==="string"&&s.length<=max*2&&/^[A-Za-z0-9_-]+$/.test(s)&&s.length%4!==1,"invalid_base64url");
 let data;try{data=atob(s.replaceAll("-","+").replaceAll("_","/")+"=".repeat((4-s.length%4)%4));}catch{throw new SafeError("invalid_base64url")}
 const out=Uint8Array.from(data,c=>c.charCodeAt(0));must(out.length<=max&&b64url(out)===s,"invalid_base64url");return out;
}
const random=(n=32)=>b64url(crypto.getRandomValues(new Uint8Array(n)));
export async function digest(s){return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256",enc.encode(s))))}
function recordKey(k){must(typeof k==="string"&&/^[a-zA-Z0-9:_-]{1,180}$/.test(k),"invalid_vault_key");return k}
export async function openVault(keyB64){
 const raw=bytes(keyB64,32);must(raw.length===32,"invalid_vault_key_size");
 const key=await crypto.subtle.importKey("raw",raw,{name:"AES-GCM"},false,["encrypt","decrypt"]);raw.fill(0);
 const aad=k=>enc.encode(AAD_PREFIX+recordKey(k));
 return Object.freeze({
 async seal(k,obj){
  const input=enc.encode(JSON.stringify(obj));must(input.length<=MAX,"vault_record_limit");
  const iv=crypto.getRandomValues(new Uint8Array(12));
  try{
   const ciphertext=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:aad(k),tagLength:128},key,input));
   return JSON.stringify({v:1,iv:b64url(iv),ct:b64url(ciphertext)});
  }finally{input.fill(0)}
 },
 async open(k,envelope){
  must(typeof envelope==="string"&&envelope.length<MAX*2,"invalid_vault_envelope");
  try{
   const p=JSON.parse(envelope);must(p?.v===1&&Object.keys(p).length===3,"invalid_vault_envelope");
   const iv=bytes(p.iv,12);must(iv.length===12,"invalid_vault_envelope");const ct=bytes(p.ct,MAX+16);
   const input=new Uint8Array(await crypto.subtle.decrypt({name:"AES-GCM",iv,additionalData:aad(k),tagLength:128},key,ct));
   try{return JSON.parse(dec.decode(input))}finally{input.fill(0)}
  }catch{throw new SafeError("vault_authentication_failed")}
 }
 });
}
export function validateWebConfig({clientId,clientSecret,ownerEmail,adminOrigin,redirectUri}){
 must(typeof clientId==="string"&&/^[A-Za-z0-9_-]+\.apps\.googleusercontent\.com$/.test(clientId),"invalid_web_client_id");
 must(typeof clientSecret==="string"&&clientSecret.length>0&&clientSecret.length<4096&&!/[\r\n]/.test(clientSecret),"invalid_web_client_secret");
 must(ownerAddress(ownerEmail),"invalid_expected_owner");
 let origin,redirect;try{origin=new URL(adminOrigin);redirect=new URL(redirectUri)}catch{throw new SafeError("invalid_https_callback")}
 must(origin.protocol==="https:"&&origin.origin===adminOrigin&&(!origin.username&&!origin.password)&&
 redirect.origin===adminOrigin&&redirect.pathname==="/admin/oauth/callback"&&!redirect.username&&!redirect.password&&!redirect.search&&!redirect.hash&&redirect.href===redirectUri,
 "invalid_https_callback");
 return Object.freeze({clientId,clientSecret,ownerEmail:ownerEmail.toLowerCase(),adminOrigin,redirectUri});
}
const SENSITIVE=new Set(["oauth:start","approval:commit","owner:test","owner:arm","owner:disarm"]);
const KNOWN=new Set([...SENSITIVE,"oauth:callback","approval:present","owner:status","owner:preview","owner:plan"]);
/* The verification callback MUST be the trusted router's actual owner verifier:
   security-key/passkey user verification and action challenge for SENSITIVE;
   a secure owner session for callback/present/status. Never provide a verifier
   that simply trusts headers, body fields, Gmail or agent assertions.
   Branded contexts cannot be reconstructed by an event POST body. */
export function createOwnerAuthority(config,verifyTrustedOwner,verificationMode="passkey"){
 must(typeof verifyTrustedOwner==="function","missing_owner_verifier");
 const issued=new WeakMap();
 return Object.freeze({
 async authenticate(request,action,binding=""){
  must(KNOWN.has(action)&&typeof binding==="string"&&binding.length<=512,"invalid_owner_action");
  const v=await verifyTrustedOwner(request,{action,binding,origin:config.adminOrigin,requireUserVerification:SENSITIVE.has(action)});
  must(v?.ownerVerified===true&&v.sessionVerified===true&&v.email===config.ownerEmail&&
    typeof v.principalId==="string"&&v.principalId.length>0&&v.principalId.length<=256&&
    typeof v.sessionId==="string"&&/^[A-Za-z0-9_-]{43,128}$/.test(v.sessionId)&&
    (!SENSITIVE.has(action)||((verificationMode==="passkey"?v.userVerified===true:verificationMode==="random-owner-password"&&v.ownerCredentialsVerified===true&&v.verificationMethod==="random-owner-password")&&v.action===action&&v.actionBinding===binding&&v.csrfVerified===true)),
    "owner_verification_failed");
  const ctx=Object.freeze({});issued.set(ctx,{action,binding,principal:v.principalId,sessionHash:await digest(v.sessionId),expires:Date.now()+60000});
  return ctx;
 },
 check(context,action,binding=""){
  const c=issued.get(context);
  must(c&&c.action===action&&c.binding===binding&&c.expires>Date.now(),"owner_context_required");return c;
 },
 require(context,action,binding=""){
  const c=this.check(context,action,binding);
  // One-time branded capability within this request. Independent passkey challenge
  // and session verification remain mandatory at the router boundary.
  issued.delete(context);return c;
 }
 });
}
function sameSession(a,c){
 return a.principal===c.principal&&a.sessionHash===c.sessionHash;
}
function newPkce(){
 const state=random(),verifier=random();return {state,verifier};
}
// STORE must implement strongly consistent atomic get/putIfAbsent/compareDelete/compareSwap.
// Use DO storage transaction, never KV, for claims, grant CAS or single-use state.
export async function beginOAuth({config,authority,context,store,vault,binding="",onDiagnostic=()=>{}}){
 const c=authority.require(context,"oauth:start",binding);
 must(await store.get(GRANT_KEY)===null,"existing_grant_not_overwritten");
 const {state,verifier}=newPkce(),key="oauth:"+await digest(state);
 const attempt={v:1,principal:c.principal,sessionHash:c.sessionHash,clientId:config.clientId,redirectUri:config.redirectUri,
   verifier,stateHash:await digest(state),expires:Date.now()+5*60000};
 must(await store.putIfAbsent(key,await vault.seal(key,attempt)),"oauth_state_collision");
 onDiagnostic({principal:c.principal,sessionHash:c.sessionHash,attempt:key,expires:attempt.expires,status:"oauth_pending"});
 const url=AUTH+"?"+new URLSearchParams({client_id:config.clientId,redirect_uri:config.redirectUri,response_type:"code",
 scope:SCOPE,access_type:"offline",prompt:"consent",login_hint:config.ownerEmail,state,code_challenge:await digest(verifier),code_challenge_method:"S256"});
 return {authorizationUrl:url}; // Owner-only 303; never give to event caller/model.
}
function readCallback(callbackUrl,config){
 let u;try{u=new URL(callbackUrl)}catch{throw new SafeError("invalid_oauth_callback")}
 must(u.origin+u.pathname===config.redirectUri&&!u.username&&!u.password&&!u.hash,"invalid_oauth_callback");
 const state=u.searchParams.get("state"),code=u.searchParams.get("code"),denied=u.searchParams.has("error");
 must(u.searchParams.getAll("state").length===1&&typeof state==="string"&&/^[A-Za-z0-9_-]{43}$/.test(state),"invalid_oauth_state");
 if(!denied)must(u.searchParams.getAll("code").length===1&&typeof code==="string"&&code.length>0&&code.length<8192&&!/[\r\n]/.test(code),"invalid_oauth_code");
 else must(u.searchParams.getAll("error").length===1&&!u.searchParams.has("code"),"invalid_oauth_callback");
 return {state,code,denied};
}
async function jsonFetch(url,options,fetchImpl){
 let response;try{response=await fetchImpl(url,{...options,redirect:"manual",signal:AbortSignal.timeout(25000)});}
 catch{throw retryable(url===TOKEN?"google_token_transport_failure":"google_identity_transport_failure")}
 if(response.status>=300&&response.status<400){try{await response.body?.cancel()}catch{}throw new SafeError("google_authorization_redirect_rejected")}
 if(!response.ok){
 if(response.status===429||response.status>=500)throw retryable("google_authorization_temporary_failure");
 // Only bounded machine codes from Google's token endpoint, never descriptions, URLs, or secrets.
 let code="google_authorization_rejected";
 if(url===TOKEN&&response.body){try{let n=0,t="",d=new TextDecoder();for await(const part of response.body){n+=part.byteLength;if(n>4096)throw Error();t+=d.decode(part,{stream:true})}const v=JSON.parse(t+d.decode())?.error;if(["invalid_client","invalid_grant","invalid_scope","unauthorized_client","access_denied"].includes(v))code="google_token_"+v}catch{}}
 throw new SafeError(code)
}
 must(response.body,"google_auth_response_missing");
 let size=0,text="",decoder=new TextDecoder();
 for await(const chunk of response.body){size+=chunk.byteLength;must(size<MAX,"google_auth_response_limit");text+=decoder.decode(chunk,{stream:true})}
 try{return JSON.parse(text+decoder.decode())}catch{throw new SafeError("google_auth_response_invalid")}
}
function googleToken(config,parameters,fetchImpl){
 return jsonFetch(TOKEN,{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded",Accept:"application/json"},
 body:new URLSearchParams({client_id:config.clientId,client_secret:config.clientSecret,...parameters}).toString()},fetchImpl);
}
function userInfo(token,fetchImpl){
 return jsonFetch(INFO,{method:"GET",headers:{Authorization:"Bearer "+token,Accept:"application/json"}},fetchImpl);
}
const tokenString=x=>typeof x==="string"&&x.length>0&&x.length<16384&&!/[\r\n]/.test(x);
function checkToken(t,scope){
 must(tokenString(t?.access_token)&&typeof t.token_type==="string"&&t.token_type.toLowerCase()==="bearer","invalid_google_token");
 return verifyScope(t.scope??scope);
}
export async function finishOAuth({config,authority,context,store,vault,callbackUrl,fetchImpl=globalThis.fetch,onDiagnostic=()=>{}}){
 const c=authority.require(context,"oauth:callback"),p=readCallback(callbackUrl,config),key="oauth:"+await digest(p.state);
 const encrypted=await store.get(key);must(encrypted!==null,"oauth_state_already_used_or_missing");
 const a=await vault.open(key,encrypted);
 must(a?.v===1&&sameSession(a,c)&&a.expires>Date.now()&&a.stateHash===await digest(p.state)&&
 a.clientId===config.clientId&&a.redirectUri===config.redirectUri&&typeof a.verifier==="string"&&/^[A-Za-z0-9_-]{43}$/.test(a.verifier),
 "oauth_state_or_session_invalid");
 // Atomically consume before any Google exchange. Wrong-session requests cannot consume it.
 must(await store.compareDelete(key,encrypted),"oauth_attempt_already_used");
 const diag={principal:c.principal,sessionHash:c.sessionHash,attempt:key,expires:a.expires};
 try{
 if(p.denied){onDiagnostic({...diag,status:"oauth_denied"});return {status:"denied"}}
 must(await store.get(GRANT_KEY)===null,"existing_grant_not_overwritten");
 const t=await googleToken(config,{grant_type:"authorization_code",code:p.code,redirect_uri:config.redirectUri,code_verifier:a.verifier},fetchImpl);
 const scope=checkToken(t);must(tokenString(t.refresh_token),"missing_offline_refresh_token");
 const sub=verifyIdentity(await userInfo(t.access_token,fetchImpl),config.ownerEmail);
 const grant={v:1,clientId:config.clientId,ownerEmail:config.ownerEmail,sub,scope,refreshToken:t.refresh_token,redirectUri:config.redirectUri};
 must(await store.putIfAbsent(GRANT_KEY,await vault.seal(GRANT_KEY,grant)),"grant_already_exists");
 onDiagnostic({...diag,status:"oauth_authorized"});
 return {status:"authorized",senderVerified:true,scopeMinimal:true};
 }catch(e){onDiagnostic({...diag,status:"oauth_failed",error:e});throw e}
}
export async function authorizeAccessTokenLease({config,store,vault,fetchImpl=globalThis.fetch}){
 const encrypted=await store.get(GRANT_KEY);must(encrypted!==null,"google_setup_required");
 const g=await vault.open(GRANT_KEY,encrypted);
 must(g?.v===1&&g.clientId===config.clientId&&g.redirectUri===config.redirectUri&&g.ownerEmail===config.ownerEmail&&
 typeof g.sub==="string"&&tokenString(g.refreshToken),"grant_binding_invalid");
 verifyScope(g.scope);
 const t=await googleToken(config,{grant_type:"refresh_token",refresh_token:g.refreshToken},fetchImpl);
 const scope=checkToken(t,g.scope);
 verifyIdentity(await userInfo(t.access_token,fetchImpl),config.ownerEmail,g.sub);
 // Concurrent OAuth refresh/explicit revocation must not be overwritten.
 let grantCipher=encrypted;
 if(t.refresh_token!==undefined){
  must(tokenString(t.refresh_token),"invalid_rotated_refresh_token");
  const replacement=await vault.seal(GRANT_KEY,{...g,scope,refreshToken:t.refresh_token});
  if(!await store.compareSwap(GRANT_KEY,encrypted,replacement))throw retryable("grant_changed_before_dispatch");
  grantCipher=replacement;
 }else if(await store.get(GRANT_KEY)!==encrypted)throw retryable("grant_changed_before_dispatch");
 // Real Google expires_in must be present for caching. Short cache on this trusted instance only.
 const expiresAt=Date.now()+Math.min(45000,Math.max(0,(Number(t.expires_in)||0)*1000-30000));
 return {token:t.access_token,grantCipher,expiresAt};
}
export async function authorizeAccessToken(options){return (await authorizeAccessTokenLease(options)).token}
export function encryptedJournal({store,vault}){
 return Object.freeze({
 async load(id){must(uuid(id),"invalid_job_id");const key="job:"+id,encrypted=await store.get(key);
  if(encrypted===null)return null;const state=await vault.open(key,encrypted);
  must(state.jobId===id,"journal_binding_invalid");return state;},
 async save(id,state){must(uuid(id)&&state?.jobId===id,"invalid_journal");
  const key="job:"+id,existing=await store.get(key),replacement=await vault.seal(key,state);
  // Router must hold the single durable dispatch lease before calling sendWake;
  // CAS additionally refuses interleaving journal writes.
  if(existing===null)must(await store.putIfAbsent(key,replacement),"journal_conflict");
  else must(await store.compareSwap(key,existing,replacement),"journal_conflict");
 }
 });
}
async function formBinding(jobId,form){
 must(typeof form?.requestState==="string"&&form.requestState.length>0&&form.requestState.length<=65536,"invalid_pending_form");
 return digest(JSON.stringify({jobId,arguments:args(jobId),requestState:form.requestState}));
}
export async function issueApprovalView({authority,context,store,vault,jobId,job,allowAudience=true}){
 const c=authority.require(context,"approval:present");
 must(uuid(jobId)&&job?.jobId===jobId&&job.status==="needs_user"&&job.form?.expires>Date.now(),"no_pending_google_form");
 const f=job.form,choices=f.choices.filter(x=>FORM_CHOICES.has(x.value)&&x.value!=="CANCEL"&&(allowAudience||x.value!=="ALLOW_AUDIENCE_ALWAYS")&&typeof x.label==="string");
 must(choices.length>0&&choices.some(x=>x.value==="DENY_ONCE"),"invalid_pending_form");
 const nonce=random(),key="approval:"+await digest(nonce);
 const record={v:1,ownerPrincipal:c.principal,ownerSessionHash:c.sessionHash,jobId,formHash:await formBinding(jobId,f),
 expires:Math.min(Date.now()+3*60000,f.expires),choices:choices.map(x=>x.value)};
 must(await store.putIfAbsent(key,await vault.seal(key,record)),"approval_nonce_collision");
 return {jobId,nonce,notice:args(jobId),message:clean(f.message),question:clean(f.question,500),
 choices:choices.map(x=>({value:x.value,label:clean(x.label,160)})),cancelAllowed:true,expires:record.expires};
 // No requestState, access token, or encrypted grant on this owner page.
}
export async function approvalActionBinding(jobId,nonce,choice){
 must(uuid(jobId)&&typeof nonce==="string"&&/^[A-Za-z0-9_-]{43}$/.test(nonce)&&FORM_CHOICES.has(choice),"invalid_approval_input");
 return digest(JSON.stringify({action:"approval:commit",jobId,nonce,choice}));
}
export async function consumeApprovalDecision({authority,context,store,vault,jobId,job,nonce,choice}){
 const binding=await approvalActionBinding(jobId,nonce,choice);
 const c=authority.require(context,"approval:commit",binding);
 const key="approval:"+await digest(nonce),encrypted=await store.get(key);
 must(encrypted!==null,"approval_nonce_used_or_missing");
 const r=await vault.open(key,encrypted);
 must(r?.v===1&&r.ownerPrincipal===c.principal&&r.ownerSessionHash===c.sessionHash&&r.jobId===jobId&&r.expires>Date.now()&&
 job?.jobId===jobId&&job.status==="needs_user"&&job.form.expires>Date.now()&&r.formHash===await formBinding(jobId,job.form)&&
 (choice==="CANCEL"||r.choices.includes(choice)&&job.form.choices.some(x=>x.value===choice)),"approval_session_or_form_invalid");
 must(await store.compareDelete(key,encrypted),"approval_nonce_already_used");
 // This is a capability only for the private, leased dispatcher. Do not echo it or expose it on gateway routes.
 return {jobId,mode:"approve",choice};
}
