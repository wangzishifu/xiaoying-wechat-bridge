/* Isolated owner-only authentication boundary. NOT a routable deployment.
   Only the trusted Notifier DO may construct it; HTTP routes must enforce
   exact method/path, bounded JSON and current action-specific input.
   Cryptographic WebAuthn verification is delegated to pinned library. */
const te=new TextEncoder(),td=new TextDecoder("utf-8",{fatal:true});
const SESSION="__Host-xiaoying-owner",PRE="__Host-xiaoying-preauth",CSRF="x-owner-csrf";
const TOKEN=/^[A-Za-z0-9_-]{43}$/;
const actions=new Set(["oauth:start","approval:commit","owner:test","owner:arm","owner:disarm"]);
const sessionActions=new Set(["oauth:callback","approval:present","owner:status","owner:preview","owner:plan"]);
const transportNames=new Set(["usb","nfc","ble","internal","hybrid","smart-card","cable"]);
export class AdminError extends Error{constructor(code,status=403){super(code);this.safeCode=code;this.status=status}}
const must=(x,code="owner_verification_failed",status=403)=>{if(!x)throw new AdminError(code,status)};
function b64(a){return btoa(String.fromCharCode(...a)).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"")}
function bin(s,max){must(typeof s==="string"&&s.length>0&&s.length<=Math.ceil(max*4/3)&&/^[A-Za-z0-9_-]+$/.test(s)&&s.length%4!==1);let a;try{a=Uint8Array.from(atob(s.replaceAll("-","+").replaceAll("_","/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0))}catch{throw new AdminError("bad_encoding")}must(a.length<=max&&b64(a)===s);return a}
function random(){return b64(crypto.getRandomValues(new Uint8Array(32)))}
async function hash(s){return b64(new Uint8Array(await crypto.subtle.digest("SHA-256",te.encode(s))))}
const goodToken=s=>typeof s==="string"&&TOKEN.test(s)&&bin(s,32).length===32;
const opaque=s=>{must(goodToken(s));return s};
function getCookie(req,name){const vals=(req.headers.get("cookie")||"").split(";").map(x=>x.trim()).filter(x=>x.startsWith(name+"="));must(vals.length===1);return opaque(vals[0].slice(name.length+1))}
function cookie(name,token,age,sameSite){return name+"="+token+"; Path=/; Secure; HttpOnly; SameSite="+sameSite+"; Max-Age="+age}
function clearCookies(){return [cookie(SESSION,"",0,"Lax"),cookie(PRE,"",0,"Strict")]}
const validCounter=n=>Number.isSafeInteger(n)&&n>=0&&n<=0xffffffff;
function validateResponse(r,type,origin,challenge,userId,credentialId){
 must(r&&typeof r==="object"&&!Array.isArray(r)&&r.type==="public-key"&&r.id===r.rawId);
 bin(r.id,1024);if(credentialId!==undefined)must(r.id===credentialId);
 must(r.response&&typeof r.response==="object"&&!Array.isArray(r.response));
 let c;try{c=JSON.parse(td.decode(bin(r.response.clientDataJSON,4096)))}catch{throw new AdminError("invalid_client_data")}
 must(c?.origin===origin&&c.challenge===challenge&&c.type===type&&(c.crossOrigin===undefined||c.crossOrigin===false)&&c.topOrigin===undefined,"wrong_webauthn_context");
 if(type==="webauthn.create"){bin(r.response.attestationObject,24576)}
 else{bin(r.response.authenticatorData,4096);bin(r.response.signature,1024);if(r.response.userHandle!==null&&r.response.userHandle!==undefined){bin(r.response.userHandle,64);must(r.response.userHandle===userId)}}
}
async function secretMatches(secret,input){
 if(typeof secret!=="string"||!(/^[A-Za-z0-9_-]{43,128}$/).test(secret)||typeof input!=="string"||input.length!==secret.length||!(/^[A-Za-z0-9_-]+$/).test(input))return false;
 const make=s=>crypto.subtle.importKey("raw",te.encode(s),{name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);
 const label=te.encode("xiaoying-owner-bootstrap-v1");
 return crypto.subtle.verify("HMAC",await make(secret),await crypto.subtle.sign("HMAC",await make(input),label),label);
}
export const initialAdminState=()=>({version:1,enrollment:"never",pending:null,usedBootstrapHashes:[],credential:null,session:null,questions:[],rate:{}});
/* SQLite state adapter: same DO transaction as application state.
   tx = fn => ctx.storage.transactionSync(fn). Never expose via RPC. */
export function sqliteAdminStore(sql,tx){
 sql.exec("CREATE TABLE IF NOT EXISTS owner_admin_state(id INTEGER PRIMARY KEY CHECK(id=1),state TEXT NOT NULL)");
 return Object.freeze({
  read(){const r=sql.exec("SELECT state FROM owner_admin_state WHERE id=1").toArray()[0];return r?JSON.parse(r.state):initialAdminState()},
  mutate(fn){return tx(()=>{const s=this.read();const result=fn(s);must(!(result instanceof Promise),"invalid_admin_transaction",503);sql.exec("INSERT INTO owner_admin_state(id,state)VALUES(1,?) ON CONFLICT(id)DO UPDATE SET state=excluded.state",JSON.stringify(s));return result})}
 });
}
function originConfig(config){
 let u;try{u=new URL(config.origin)}catch{throw new AdminError("invalid_admin_origin",503)}
 must(u.origin===config.origin&&u.protocol==="https:"&&!u.port&&!u.username&&!u.password&&u.hostname!=="workers.dev"&&u.hostname.split(".").length>=3,"invalid_admin_origin",503);
 must(config.rpId===u.hostname&&typeof config.ownerEmail==="string"&&/^[a-z0-9._+%-]+@gmail\.com$/.test(config.ownerEmail),"invalid_owner_config",503);
 return Object.freeze({origin:u.origin,rpId:u.hostname,ownerEmail:config.ownerEmail,bootstrapSecret:config.bootstrapSecret,allowSyncedPasskey:config.allowSyncedPasskey===true});
}
export function createAdminBoundary({config,store,webauthn,currentFingerprint,now=Date.now}){
 const c=originConfig(config);must(store&&typeof store.read==="function"&&typeof store.mutate==="function"&&typeof currentFingerprint==="function","admin_unavailable",503);
 for(const f of ["generateRegistrationOptions","verifyRegistrationResponse","generateAuthenticationOptions","verifyAuthenticationResponse"])must(typeof webauthn?.[f]==="function","webauthn_library_required",503);
 function verifyRoute(req,method,originRequired=true){
  let u;try{u=new URL(req.url)}catch{throw new AdminError("invalid_admin_request")}
  must(u.origin===c.origin&&req.method===method&&(!originRequired||req.headers.get("origin")===c.origin)&&!req.headers.has("authorization")&&!req.headers.has("x-wake-signature")&&!req.headers.has("x-wake-ts")&&!req.headers.has("x-wake-nonce"),"invalid_admin_request");
  if(method==="POST")must(!u.search&&req.headers.get("content-type")?.split(";")[0].trim()==="application/json","invalid_admin_request");
 }
 function rate(kind,max){store.mutate(s=>{const t=now(),r=s.rate[kind];s.rate[kind]=!r||t-r.since>=60000||t<r.since?{since:t,count:1}:{...r,count:r.count+1};must(s.rate[kind].count<=max,"admin_rate_limit",429)})}
 function checkEnrolled(s){must(s.version===1&&s.enrollment==="enrolled"&&s.credential?.epoch&&s.credential?.owner===c.ownerEmail,"not_enrolled")}
 function checkDevice(info){must(["singleDevice","multiDevice"].includes(info.credentialDeviceType)&&typeof info.credentialBackedUp==="boolean");
  if(!c.allowSyncedPasskey)must(info.credentialDeviceType==="singleDevice"&&info.credentialBackedUp===false,"device_bound_passkey_required")}
 function checkSession(s,sh,csrfHash){checkEnrolled(s);const a=s.session;must(a&&a.hash===sh&&a.epoch===s.credential.epoch&&a.expires>now()&&(!csrfHash||a.csrfHash===csrfHash),"owner_session_required");return s.credential}
 async function sessionData(req,csrf){return {sid:getCookie(req,SESSION),sh:await hash(getCookie(req,SESSION)),csrfHash:csrf?await hash(opaque(req.headers.get(CSRF))):null}}
 async function preData(req){const pre=getCookie(req,PRE);return {preHash:await hash(pre),csrfHash:await hash(opaque(req.headers.get(CSRF)))}}
 function challenge(s,id,kind,session,csrf,action,binding,fp){const q=s.questions.find(x=>x.id===id);must(q&&q.kind===kind&&q.sessionHash===session&&q.csrfHash===csrf&&q.expires>now()&&q.action===action&&q.binding===binding&&q.fingerprint===fp,"stale_owner_challenge");return q}
 function prune(s){s.questions=s.questions.filter(q=>q.expires>now());must(s.questions.length<8,"admin_challenge_limit",429)}
 function fp(action,binding){const result=currentFingerprint(action,binding);must(typeof result==="string"&&result.length>0&&result.length<=512,"action_state_unavailable",409);return result}
 function actionValid(action,binding){must(actions.has(action)&&typeof binding==="string"&&binding.length<=512&&(action==="oauth:start"||binding.length>=16),"invalid_owner_action")}
 async function verifiedAuth(r,cred,challengeValue){
  validateResponse(r,"webauthn.get",c.origin,challengeValue,cred.userId,cred.id);
  let result;try{result=await webauthn.verifyAuthenticationResponse({response:r,expectedChallenge:challengeValue,expectedOrigin:c.origin,expectedRPID:c.rpId,requireUserVerification:true,credential:{id:cred.id,publicKey:bin(cred.key,2048),counter:cred.counter,transports:cred.transports}})}catch{throw new AdminError("passkey_verification_failed")}
  const a=result?.authenticationInfo;must(result?.verified===true&&a?.userVerified===true&&a.credentialID===cred.id&&a.origin===c.origin&&a.rpID===c.rpId&&validCounter(a.newCounter)&&((cred.counter===0&&a.newCounter===0)||a.newCounter>cred.counter),"passkey_verification_failed");checkDevice(a);return a;
 }
 async function authOptions(cred,challengeValue,timeout){
  const o=await webauthn.generateAuthenticationOptions({rpID:c.rpId,allowCredentials:[{id:cred.id,transports:cred.transports}],challenge:bin(challengeValue,32),userVerification:"required",timeout});
  must(o?.challenge===challengeValue&&o.rpId===c.rpId&&o.userVerification==="required","invalid_webauthn_options",503);return o;
 }
 function resultFacts(sid,cred,extra={}){return Object.freeze({ownerVerified:true,sessionVerified:true,email:c.ownerEmail,principalId:cred.epoch,sessionId:sid,...extra})}
 return Object.freeze({
 async startEnrollment(req,secret){
  verifyRoute(req,"POST");
  must(await secretMatches(c.bootstrapSecret,secret),"bootstrap_denied");rate("bootstrap",5);
  const bootstrapHash=await hash(c.bootstrapSecret);
  // A used secret never starts a second reservation. Before enrollment only,
  // an owner changing the Worker secret outside this app can recover an expired
  // reservation. There is intentionally no HTTP reset/rotate endpoint.
  const mayStart=s=>!s.credential&&Array.isArray(s.usedBootstrapHashes)&&s.usedBootstrapHashes.length<4&&
   !s.usedBootstrapHashes.includes(bootstrapHash)&&(s.enrollment==="never"||(s.enrollment==="reserved"&&s.pending?.expires<=now()));
  must(mayStart(store.read()),"bootstrap_closed");
  const pre=random(),csrf=random(),challengeValue=random(),userId=random(),id=random();
  const [preHash,csrfHash]=await Promise.all([hash(pre),hash(csrf)]);
  const options=await webauthn.generateRegistrationOptions({rpName:"小鹰私人通知控制台",rpID:c.rpId,userName:"owner",userDisplayName:"Owner",userID:bin(userId,32),challenge:bin(challengeValue,32),timeout:180000,attestationType:"none",supportedAlgorithmIDs:[-7],authenticatorSelection:{residentKey:"required",userVerification:"required"}});
  must(options?.challenge===challengeValue&&options?.rp?.id===c.rpId&&options?.user?.id===userId&&options?.authenticatorSelection?.userVerification==="required","invalid_webauthn_options",503);
  store.mutate(s=>{must(mayStart(s),"bootstrap_closed");s.enrollment="reserved";s.usedBootstrapHashes.push(bootstrapHash);s.pending={id,preHash,csrfHash,bootstrapHash,challenge:challengeValue,userId,expires:now()+180000}});
  return {options,challengeId:id,csrf,setCookie:cookie(PRE,pre,180,"Strict")};
 },
 async finishEnrollment(req,{challengeId,response}){
  verifyRoute(req,"POST");opaque(challengeId);const p=await preData(req),snapshot=store.read();const q=snapshot.pending;
  must(typeof c.bootstrapSecret==="string"&&/^[A-Za-z0-9_-]{43,128}$/.test(c.bootstrapSecret),"bootstrap_closed");
  const bootstrapHash=await hash(c.bootstrapSecret);
  const valid=s=>s.enrollment==="reserved"&&!s.credential&&s.pending?.id===challengeId&&s.pending.preHash===p.preHash&&s.pending.csrfHash===p.csrfHash&&s.pending.bootstrapHash===bootstrapHash&&s.pending.expires>now();
  must(valid(snapshot),"bootstrap_closed");rate("enrollment_finish",6);validateResponse(response,"webauthn.create",c.origin,q.challenge,q.userId);
  let v;try{v=await webauthn.verifyRegistrationResponse({response,expectedChallenge:q.challenge,expectedOrigin:c.origin,expectedRPID:c.rpId,requireUserVerification:true,requireUserPresence:true,supportedAlgorithmIDs:[-7]})}catch{throw new AdminError("passkey_verification_failed")}
  const a=v?.registrationInfo,cred=a?.credential;must(v?.verified===true&&a?.fmt==="none"&&a.userVerified===true&&a.origin===c.origin&&a.rpID===c.rpId&&cred?.id===response.id&&cred.publicKey instanceof Uint8Array&&cred.publicKey.length>0&&cred.publicKey.length<=2048&&validCounter(cred.counter),"passkey_verification_failed");checkDevice(a);
  const epoch=random(),transports=Array.isArray(cred.transports)?[...new Set(cred.transports.filter(x=>transportNames.has(x)))]:[];
  store.mutate(s=>{must(valid(s),"bootstrap_closed");s.enrollment="enrolled";s.pending=null;s.credential={owner:c.ownerEmail,epoch,version:1,id:cred.id,key:b64(cred.publicKey),counter:cred.counter,userId:q.userId,transports,deviceType:a.credentialDeviceType};s.session=null;s.questions=[]});
  return {status:"enrolled",setCookie:cookie(PRE,"",0,"Strict")}; // A later login must prove possession of the credential.
 },
 async startLogin(req){
  verifyRoute(req,"POST");rate("login",12);const s=store.read();checkEnrolled(s);const cred=s.credential;
  const pre=random(),csrf=random(),id=random(),challengeValue=random(),[sh,ch]=await Promise.all([hash(pre),hash(csrf)]);const options=await authOptions(cred,challengeValue,120000);
  store.mutate(x=>{checkEnrolled(x);must(x.credential.epoch===cred.epoch&&x.credential.version===cred.version,"stale_credentials");prune(x);x.questions.push({id,kind:"login",sessionHash:sh,csrfHash:ch,challenge:challengeValue,epoch:cred.epoch,expires:now()+120000})});
  return {options,challengeId:id,csrf,setCookie:cookie(PRE,pre,120,"Strict")};
 },
 async finishLogin(req,{challengeId,response}){
  verifyRoute(req,"POST");opaque(challengeId);const p=await preData(req),s=store.read();checkEnrolled(s);const q=challenge(s,challengeId,"login",p.preHash,p.csrfHash),cred=s.credential;must(q.epoch===cred.epoch,"stale_owner_challenge");rate("login_finish",12);
  const a=await verifiedAuth(response,cred,q.challenge);const sid=random(),csrf=random(),[sh,ch]=await Promise.all([hash(sid),hash(csrf)]);
  store.mutate(x=>{checkEnrolled(x);challenge(x,challengeId,"login",p.preHash,p.csrfHash);must(x.credential.epoch===cred.epoch&&x.credential.version===cred.version,"stale_credentials");x.credential.counter=a.newCounter;x.credential.version++;x.questions=[];x.session={hash:sh,csrfHash:ch,epoch:cred.epoch,expires:now()+10*60000}});
  return {status:"authenticated",csrf,setCookies:[cookie(SESSION,sid,600,"Lax"),cookie(PRE,"",0,"Strict")]};
 },
 async refreshCsrf(req){
  verifyRoute(req,"POST");rate("view",30);must(req.headers.get("x-admin-view")==="1","invalid_admin_request");const p=await sessionData(req,false),csrf=random(),ch=await hash(csrf);
  store.mutate(s=>{checkSession(s,p.sh,null);s.session.csrfHash=ch;s.questions=s.questions.filter(q=>q.kind!=="action")});return {csrf};
 },
 async startAction(req,{action,binding}){
  verifyRoute(req,"POST");rate("action",30);actionValid(action,binding);const p=await sessionData(req,true),first=store.read(),cred=checkSession(first,p.sh,p.csrfHash),fingerprint=fp(action,binding);
  if(action==="oauth:start")must(first.session.expires-now()>=5*60000,"reauthenticate_before_oauth");
  const id=random(),challengeValue=random(),options=await authOptions(cred,challengeValue,90000);
  store.mutate(s=>{const current=checkSession(s,p.sh,p.csrfHash);must(current.version===cred.version&&fp(action,binding)===fingerprint,"action_state_changed",409);prune(s);s.questions.push({id,kind:"action",sessionHash:p.sh,csrfHash:p.csrfHash,challenge:challengeValue,epoch:cred.epoch,action,binding,fingerprint,expires:now()+90000})});
  return {options,challengeId:id};
 },
 /* IN-PROCESS ONLY. Router passes original Request and narrow parsed proof, not
    arbitrary caller-supplied facts. The actual side effect must still perform
    its own journal/grant/armed/CAS check immediately before sending. */
 async verifyTrustedOwner(input,options){
  const req=input?.request;must(req instanceof Request&&options?.origin===c.origin,"invalid_owner_request");
  const {action,binding="",requireUserVerification}=options;
  if(sessionActions.has(action)){
   must(requireUserVerification===false,"invalid_owner_action");const mutating=action!=="oauth:callback"&&action!=="owner:status";verifyRoute(req,mutating?"POST":"GET",mutating);
   const expected={"oauth:callback":"/admin/oauth/callback","approval:present":"/admin/approval/present","owner:status":"/admin/status","owner:preview":"/admin/action/preview","owner:plan":"/admin/action/options"}[action];
   const u=new URL(req.url);must(u.pathname===expected&&(action==="oauth:callback"||!u.search),"invalid_admin_request");
   const p=await sessionData(req,mutating);return resultFacts(p.sid,checkSession(store.read(),p.sh,p.csrfHash),{csrfVerified:mutating});
  }
  must(requireUserVerification===true,"invalid_owner_action");actionValid(action,binding);verifyRoute(req,"POST");must(new URL(req.url).pathname==="/admin/action/commit","invalid_admin_request");rate("action_finish",30);
  const {challengeId,response}=input.proof||{};opaque(challengeId);const p=await sessionData(req,true),s=store.read(),cred=checkSession(s,p.sh,p.csrfHash),fingerprint=fp(action,binding);
  const q=challenge(s,challengeId,"action",p.sh,p.csrfHash,action,binding,fingerprint);must(q.epoch===cred.epoch,"stale_owner_challenge");rate("login_finish",12);
  const a=await verifiedAuth(response,cred,q.challenge);
  store.mutate(x=>{const current=checkSession(x,p.sh,p.csrfHash);must(current.version===cred.version&&fp(action,binding)===fingerprint,"action_state_changed",409);challenge(x,challengeId,"action",p.sh,p.csrfHash,action,binding,fingerprint);x.questions=x.questions.filter(z=>z.id!==challengeId);current.counter=a.newCounter;current.version++});
  return resultFacts(p.sid,cred,{userVerified:true,csrfVerified:true,action,actionBinding:binding});
 },
 async logout(req){
  verifyRoute(req,"POST");const p=await sessionData(req,true);
  store.mutate(s=>{checkSession(s,p.sh,p.csrfHash);s.session=null;s.questions=[]});return {status:"logged_out",setCookies:clearCookies()};
 }
 });
}
