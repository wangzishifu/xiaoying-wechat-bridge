/** Test-stage only, disabled unless explicitly configured; private key stays in Site. */
import {personalMailWakeSnapshot} from './mail-wake-state.ts';
import {requireValue,BridgeError} from './errors.ts';
import type {Database} from './database.ts'; import type {Env} from './config.ts';
import {mailWakeFloor,mailWakeSigningKey,cutoverEnabled,type MailCutover} from './mail-cutover.ts';
import type {Vault} from './security.ts';
import {recordMailNotice,validMailId} from './mail-notice.ts';
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const pos=(x:unknown): x is number=>typeof x==='number'&&Number.isSafeInteger(x)&&x>0;
const b64=(b:Uint8Array)=>btoa(String.fromCharCode(...b)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
async function config(db:Database,e:Env,ch:unknown,vault:Vault){
 const site=e.MAIL_WAKE_SITE_ID,aud=e.MAIL_WAKE_AUDIENCE;
 requireValue(e.MAIL_WAKE_ATTEST_ENABLED==='true'&&cutoverEnabled(site)&&aud&&aud.length<=128,'mail_attest_disabled',404);
 requireValue(typeof ch==='string'&&uuid.test(ch),'invalid_challenge',400);
 const cut=await mailWakeFloor(db,site);requireValue(cut,'mail_cutover_required');
 const key=await mailWakeSigningKey(db,site,vault);
 return {site,aud,cut,ch,key};
}
type Snapshot=Awaited<ReturnType<typeof personalMailWakeSnapshot>>;
function healthy(a:Snapshot){return a.meta.bound&&a.healthy&&a.liveSubscriptions===0;}
function fresh(a:Snapshot,cut:MailCutover){return healthy(a)&&a.unverifiedCount===0&&pos(a.oldestSourceAt)&&a.oldestSourceAt>cut.cutover_at&&pos(a.newestSourceAt)&&a.newestSourceAt<=a.meta.observed_at+120000;}
async function sign(key:CryptoKey,value:unknown){const bytes=new TextEncoder().encode(JSON.stringify(value));const sig=new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,bytes));requireValue(sig.length===64,'mail_attest_unavailable',503);return {payload:b64(bytes),signature:b64(sig)};}
export async function attest(db:Database,e:Env,id:string,leaseHash:string,maxSessionMs:number,challenge:unknown,vault:Vault,jobId?:unknown){
 const {site,aud,cut,ch,key}=await config(db,e,challenge,vault);
 requireValue(jobId===undefined||validMailId(jobId),'mail_notice_invalid',400);
 const a=await personalMailWakeSnapshot(db,site,id,leaseHash,maxSessionMs),m=a.meta;
 const head=m.first_sequence,tail=m.last_sequence,count=m.pending_count,s=m.session_id;
 requireValue(fresh(a,cut)&&['waking','wake_failed'].includes(m.state??'')&&pos(head)&&pos(tail)&&pos(count)&&head>cut.floor&&tail>=head&&count<=tail-head+1&&typeof s==='string'&&uuid.test(s),'mail_queue_not_eligible');
 const iat=m.observed_at,exp=Math.min(iat+8000,a.gatewayLeaseUntil); requireValue(Date.now()+500<exp,'mail_proof_stale');
 const proof=await sign(key,['wechat-mail-wake-v1',aud,site,ch,iat,exp,'personal',m.state,head,tail,count,s]);
 const f=await personalMailWakeSnapshot(db,site,id,leaseHash,maxSessionMs),n=f.meta;
 requireValue(fresh(f,cut)&&n.state===m.state&&n.session_id===s&&n.first_sequence===head&&n.last_sequence===tail&&n.pending_count===count&&f.gatewayLeaseUntil>=exp&&Date.now()<exp,'mail_proof_stale');
 if(jobId!==undefined)await recordMailNotice(db,site,jobId,cut,{session:s,head,tail,count},id,leaseHash,Date.now());
 requireValue(Date.now()<exp,'mail_proof_stale');
 return proof;
}

function ready(a:Snapshot,cut:MailCutover){return healthy(a)&&a.meta.pending_count===0&&a.meta.state!=='active'&&a.openJobs===0&&a.maxSequence>=cut.floor;}
export async function readinessAttest(db:Database,e:Env,id:string,leaseHash:string,maxSessionMs:number,challenge:unknown,vault:Vault){
 const {site,aud,cut,ch,key}=await config(db,e,challenge,vault);
 const a=await personalMailWakeSnapshot(db,site,id,leaseHash,maxSessionMs);requireValue(ready(a,cut),'mail_readiness_not_eligible');
 const iat=a.meta.observed_at,exp=Math.min(iat+8000,a.gatewayLeaseUntil);requireValue(Date.now()+500<exp,'mail_proof_stale');
 const proof=await sign(key,['wechat-mail-ready-v1',aud,site,ch,iat,exp,'personal',cut.floor,'ready']);
 const b=await personalMailWakeSnapshot(db,site,id,leaseHash,maxSessionMs);
 requireValue(ready(b,cut)&&b.gatewayLeaseUntil>=exp&&Date.now()<exp,'mail_proof_stale');
 return proof;
}
