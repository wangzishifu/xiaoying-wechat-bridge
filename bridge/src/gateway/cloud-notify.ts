import {createHash,createHmac,randomBytes} from 'node:crypto';
import type {BridgePort} from './multi-contracts.ts';
import type {GatewayAuth} from '../shared/contracts.ts';
import type {MailNoticeHook} from './mail-notice-controller.ts';
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const obj=(x:any,keys:string[])=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const control=new Set(['disarmed','held','in_flight','daily_limit','cooldown','covered','stale','stale_or_wait']);
const settled=new Set(['accepted','unknown','blocked','needs_user','await_fresh','approval_ready','manual_retry']);
function terminal(x:any){if(obj(x,['status'])&&control.has(x.status))return x.status as string;if(obj(x,['status','jobId'])&&settled.has(x.status)&&uuid.test(x.jobId))return x.status as string;throw Error('notifier_response_invalid');}
function challenge(x:any,second:boolean){const hasJob=second||typeof x?.jobId==='string';if(!obj(x,hasJob?['status','jobId','challenge','expires']:['status','challenge','expires'])||x.status!==(second?'await_dispatch':'challenge')||(hasJob&&!uuid.test(x.jobId))||!uuid.test(x.challenge)||!Number.isSafeInteger(x.expires)||x.expires<=Date.now()||x.expires>Date.now()+22000)throw Error('notifier_challenge_invalid');return x.challenge as string;}
async function readJson(r:Response){if(!r.ok||r.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase()!=='application/json'){await r.body?.cancel();throw Error('notifier_response_unavailable');}const reader=r.body?.getReader();if(!reader)throw Error('notifier_response_empty');const parts:Uint8Array[]=[];let n=0;for(;;){const {value,done}=await reader.read();if(done)break;n+=value.length;if(n>4096){await reader.cancel();throw Error('notifier_response_too_large');}parts.push(value);}return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(parts)));}
export interface CloudNotifyConfig {origin:string;site:string;hmac:string;floor:number}
export function validateCloudNotify(c:CloudNotifyConfig){const u=new URL(c.origin),key=Buffer.from(c.hmac,'base64url');if(u.protocol!=='https:'||u.origin!==c.origin||!uuid.test(c.site)||key.length!==32||key.toString('base64url')!==c.hmac||!Number.isSafeInteger(c.floor)||c.floor<0)throw Error('Invalid cloud notice configuration');return key}
function makePoster(c:CloudNotifyConfig,request:typeof fetch){
 const key=validateCloudNotify(c);
 return async (path:'/v1/challenge'|'/v1/wake'|'/v1/readiness-challenge'|'/v1/readiness',data:unknown,signal:AbortSignal)=>{const raw=JSON.stringify(data),ts=String(Date.now()),nonce=Buffer.from(randomBytes(16)).toString('base64url'),digest=createHash('sha256').update(raw,'utf8').digest('base64url'),signature=createHmac('sha256',key).update('POST\n'+path+'\n'+ts+'\n'+nonce+'\n'+digest,'utf8').digest('base64url');return readJson(await request(c.origin+path,{method:'POST',redirect:'error',headers:{'content-type':'application/json','x-wake-ts':ts,'x-wake-nonce':nonce,'x-wake-signature':signature},body:raw,signal:AbortSignal.any([signal,AbortSignal.timeout(path==='/v1/wake'?90000:12000)])}));};
}
function checkedProof(proof:any){if(!obj(proof,['payload','signature'])||typeof proof.payload!=='string'||!/^[A-Za-z0-9_-]{1,2731}$/.test(proof.payload)||typeof proof.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(proof.signature))throw Error('notifier_proof_invalid');return proof;}
export function makeExchange(bridge:BridgePort,auth:()=>GatewayAuth,c:CloudNotifyConfig,request=fetch){
 const post=makePoster(c,request);
 async function prove(ch:string,signal:AbortSignal,jobId?:string){const proof=checkedProof(await bridge.post<any>('mail-wake-attestation',{...auth(),participant_id:'personal',challenge:ch,...(jobId?{job_id:jobId}:{})},signal));auth();return post('/v1/wake',proof,signal);}
 return async (signal:AbortSignal)=>{auth();const q=await post('/v1/challenge',{site:c.site},signal);if(q?.status!=='challenge')return terminal(q);const offer=await prove(challenge(q,false),signal,q.jobId);if(offer?.status!=='await_dispatch')return terminal(offer);return terminal(await prove(challenge(offer,true),signal,offer.jobId));};
}
export function makeReadinessExchange(bridge:BridgePort,auth:()=>GatewayAuth,c:CloudNotifyConfig,request=fetch){
 const post=makePoster(c,request),states=new Set(['armed','held','disarmed']);
 const result=(x:any)=>{if(!obj(x,['status'])||!states.has(x.status))throw Error('notifier_readiness_invalid');return x.status as string;};
 return async(signal:AbortSignal)=>{auth();const q=await post('/v1/readiness-challenge',{site:c.site},signal);if(q?.status!=='readiness_challenge')return result(q);
  if(!obj(q,['status','challenge','expires'])||!uuid.test(q.challenge)||!Number.isSafeInteger(q.expires)||q.expires<=Date.now()||q.expires>Date.now()+22000)throw Error('notifier_readiness_invalid');
  const proof=checkedProof(await bridge.post<any>('mail-readiness-attestation',{...auth(),participant_id:'personal',challenge:q.challenge},signal));
  let p:any;try{p=JSON.parse(Buffer.from(proof.payload,'base64url').toString('utf8'))}catch{throw Error('notifier_readiness_invalid');}
  if(!Array.isArray(p)||p.length!==9||p[0]!=='wechat-mail-ready-v1'||p[2]!==c.site||p[3]!==q.challenge||p[6]!=='personal'||p[7]!==c.floor||p[8]!=='ready')throw Error('notifier_readiness_invalid');
  auth();return result(await post('/v1/readiness',proof,signal));};
}
export class CloudMailNoticeHook implements MailNoticeHook{
 private active=false;private dirty=false;private working?:Promise<void>;private recoverUntil=0;private readinessUntil=0;private next=0;private startup=false;
 private readonly exchange:ReturnType<typeof makeExchange>;private readonly readiness:ReturnType<typeof makeReadinessExchange>;
 constructor(private readonly bridge:BridgePort,private readonly auth:()=>GatewayAuth,private readonly c:CloudNotifyConfig,request=fetch,private readonly now=Date.now,private readonly report:()=>void=()=>{}){this.exchange=makeExchange(bridge,auth,c,request);this.readiness=makeReadinessExchange(bridge,auth,c,request)}
 start(signal:AbortSignal){if(signal.aborted||this.active)return;this.active=true;this.startup=true;this.readinessUntil=this.now()+300000}
 poke(signal:AbortSignal){if(!this.active||signal.aborted)return;this.dirty=true;if(this.working)return;this.working=this.drain(signal).catch(()=>{this.recoverUntil=0;this.report()}).finally(()=>{this.working=undefined;if(this.dirty&&this.active&&!signal.aborted)this.poke(signal)});}
 reconcile(signal:AbortSignal){const now=this.now();if(this.startup){this.startup=false;this.next=now+30000;this.poke(signal)}else if(now<=Math.max(this.recoverUntil,this.readinessUntil)&&now>=this.next){this.next=now+30000;this.poke(signal)}}
 private async drain(signal:AbortSignal){while(this.active&&this.dirty&&!signal.aborted){this.dirty=false;
  const m=await this.bridge.post<any>('mail-wake-state',{...this.auth(),participant_id:'personal'},signal);
  if(m?.site===this.c.site&&m.participant_id==='personal'&&m.bound===true&&m.pending_count===0&&this.now()<=this.readinessUntil){const s=await this.readiness(signal);if(s==='armed')this.readinessUntil=0;continue}
  if(!m||m.site!==this.c.site||m.participant_id!=='personal'||m.bound!==true||!['waking','wake_failed'].includes(m.state)||!Number.isSafeInteger(m.pending_count)||m.pending_count<=0||!Number.isSafeInteger(m.first_sequence)||m.first_sequence<=this.c.floor||!Number.isSafeInteger(m.last_sequence)||m.last_sequence<m.first_sequence||!uuid.test(m.session_id)||!Number.isSafeInteger(m.observed_at)||Math.abs(this.now()-m.observed_at)>10000){this.recoverUntil=0;continue}
  if(!this.active||signal.aborted)return;
  const s=await this.exchange(signal),now=this.now();if(['needs_user','await_fresh','approval_ready','cooldown','in_flight','stale_or_wait'].includes(s)){if(this.recoverUntil<now)this.recoverUntil=now+300000;this.next=now+30000}
  else if(s!=='held')this.recoverUntil=0;
 }} 
 async stop(){this.active=false;this.dirty=false;this.recoverUntil=0;this.readinessUntil=0;await this.working;}
}
