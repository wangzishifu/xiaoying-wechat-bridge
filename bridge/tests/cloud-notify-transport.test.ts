import {test} from 'node:test';import assert from 'node:assert/strict';
import {makeExchange,makeReadinessExchange,CloudMailNoticeHook,type CloudNotifyConfig} from '../src/gateway/cloud-notify.ts';
import type {BridgePort} from '../src/gateway/multi-contracts.ts';
const {verifyGateway}=await import(new URL('../../notifier/src/protocol.mjs',import.meta.url).href);
const site='11111111-1111-4111-8111-111111111111',origin='https://synthetic.example',hmac=Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url'),jobId=crypto.randomUUID();
const config:CloudNotifyConfig={site,origin,hmac,floor:1};
const auth=()=>({gateway_id:'synthetic-gateway',lease_token:'SYNTHETIC_LEASE_NOT_FOR_WORKER'});
const fakeProof={payload:Buffer.from('synthetic metadata').toString('base64url'),signature:Buffer.alloc(64).toString('base64url')};
const safeJson=(x:unknown)=>new Response(JSON.stringify(x),{headers:{'content-type':'application/json'}});
function f(replies:unknown[]){
 const challenges:string[]=[];const requests:string[]=[];const jobs:unknown[]=[];
 const bridge={post:async (p:string,data:Record<string,unknown>)=>{assert.equal(p,'mail-wake-attestation');assert.equal(data.lease_token,auth().lease_token);assert.equal(data.participant_id,'personal');challenges.push(String(data.challenge));jobs.push(data.job_id);return fakeProof},uploadAttachment:async()=>{throw Error('not allowed')}} as unknown as BridgePort;
 const request=(async(url:string,init:RequestInit)=>{const u=new URL(url);assert.equal(u.origin,origin);assert.equal(init.redirect,'error');assert.equal(init.method,'POST');const r=new Request(url,init),body=new TextEncoder().encode(String(init.body));await verifyGateway(r,body,hmac,Date.now());assert.ok(!r.headers.has('authorization'));assert.doesNotMatch(String(init.body),/SYNTHETIC_LEASE/);requests.push(u.pathname);const x=replies.shift();if(x instanceof Error)throw x;return safeJson(x)}) as typeof fetch;
 return {bridge,request,challenges,requests,jobs};
}
test('gateway obtains independent two-phase Site proofs and sends exact Worker HMAC protocol only',async()=>{
 const a=crypto.randomUUID(),b=crypto.randomUUID(),exp=Date.now()+19000;
 const x=f([{status:'challenge',challenge:a,expires:exp},{status:'await_dispatch',challenge:b,expires:exp,jobId},{status:'accepted',jobId}]);
 assert.equal(await makeExchange(x.bridge,auth,config,x.request)(new AbortController().signal),'accepted');assert.deepEqual(x.challenges,[a,b]);assert.deepEqual(x.requests,['/v1/challenge','/v1/wake','/v1/wake']);
 assert.deepEqual(x.jobs,[undefined,jobId]);
});
test('held/uncertain responses do not reuse challenge or blindly retry',async()=>{
 const a=crypto.randomUUID(),exp=Date.now()+19000;
 const h=f([{status:'held'}]);assert.equal(await makeExchange(h.bridge,auth,config,h.request)(new AbortController().signal),'held');assert.equal(h.requests.length,1);assert.equal(h.challenges.length,0);
 const x=f([{status:'challenge',challenge:a,expires:exp},new Error('simulated timeout')]);await assert.rejects(()=>makeExchange(x.bridge,auth,config,x.request)(new AbortController().signal));assert.equal(x.requests.length,2);assert.equal(x.challenges.length,1);
});
test('readiness uses separate HMAC paths, exact published floor and no mail dispatch',async()=>{
 const ch=crypto.randomUUID(),calls:string[]=[];
 const bridge={post:async(p:string,data:Record<string,unknown>)=>{assert.equal(p,'mail-readiness-attestation');assert.equal(data.challenge,ch);return {payload:Buffer.from(JSON.stringify(['wechat-mail-ready-v1','aud',site,ch,Date.now(),Date.now()+8000,'personal',config.floor,'ready'])).toString('base64url'),signature:Buffer.alloc(64).toString('base64url')}},uploadAttachment:async()=>{throw Error('not allowed')}} as unknown as BridgePort;
 const req=(async(url:string,init:RequestInit)=>{const path=new URL(url).pathname,r=new Request(url,init);await verifyGateway(r,new TextEncoder().encode(String(init.body)),hmac,Date.now());calls.push(path);return safeJson(path==='/v1/readiness-challenge'?{status:'readiness_challenge',challenge:ch,expires:Date.now()+19000}:{status:'armed'})}) as typeof fetch;
 assert.equal(await makeReadinessExchange(bridge,auth,config,req)(new AbortController().signal),'armed');assert.deepEqual(calls,['/v1/readiness-challenge','/v1/readiness']);
 calls.length=0;await assert.rejects(()=>makeReadinessExchange(bridge,auth,{...config,floor:config.floor+1},req)(new AbortController().signal));assert.deepEqual(calls,['/v1/readiness-challenge']);
});
test('stale challenge rejected before proof and old prefix never wakes',async()=>{
 const x=f([{status:'challenge',challenge:crypto.randomUUID(),expires:Date.now()-1}]);await assert.rejects(()=>makeExchange(x.bridge,auth,config,x.request)(new AbortController().signal));assert.equal(x.challenges.length,0);
 let calls=0;const bridge={post:async()=>({site,participant_id:'personal',bound:true,state:'waking',pending_count:1,first_sequence:1,last_sequence:1,session_id:crypto.randomUUID(),observed_at:Date.now()}),uploadAttachment:async()=>{throw Error('not allowed')}} as unknown as BridgePort;
 const hook=new CloudMailNoticeHook(bridge,auth,config,(async()=>{calls++;throw Error('should not call')}) as typeof fetch);
 const sig=new AbortController().signal;hook.start(sig);hook.poke(sig);await new Promise(r=>setTimeout(r,30));await hook.stop();assert.equal(calls,0);
});
