import {test} from 'node:test';import assert from 'node:assert/strict';
import {mkdtemp,rm,readFile} from 'node:fs/promises';import {tmpdir} from 'node:os';import {join} from 'node:path';
import {ParticipantRuntime} from '../src/gateway/participant-runtime.ts';import {Journal} from '../src/gateway/storage.ts';
import {MailNoticeController} from '../src/gateway/mail-notice-controller.ts';import {NoticeStore} from '../src/gateway/mail-notice-state.mjs';
import type {BridgePort,IlinkPort} from '../src/gateway/multi-contracts.ts';import {eventually,message} from './helpers.ts';
const SITE='11111111-1111-4111-8111-111111111111',SESSION='22222222-2222-4222-8222-222222222222';
const auth=()=>({gateway_id:'fake-gateway',lease_token:'fake-lease'});
const meta=(over:Record<string,unknown>={})=>({version:1,site:SITE,participant_id:'personal',bound:true,pending_count:1,first_sequence:1,last_sequence:1,session_id:SESSION,state:'waking',observed_at:Date.now(),...over});
const fakeBridge=(handler:(route:string,body:unknown)=>Promise<unknown>):BridgePort=>({post:async <T>(route:string,body:unknown)=>await handler(route,body) as T,uploadAttachment:async()=>{throw Error('unused')}});
test('post-ingest personal hook only after authoritative commit and durable cursor save',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'mail-gateway-dry-'));t.after(()=>rm(dir,{recursive:true,force:true}));
 for(const [id,success] of [['personal',true],['other',true],['personal',false]] as const){
  const path=join(dir,id+'-'+success+'.json'),journal=await Journal.load(path);journal.data.pending={previous_cursor:'',cursor:'next',messages:[message('x')]};await journal.save();
  const abort=new AbortController();let pokes=0,read:Promise<any>|undefined;const bridge=fakeBridge(async route=>{assert.equal(route,'ingest');if(!success){abort.abort();throw Error('fake ingest failure')}return {accepted:true}});
  const ilink={updates:async()=>{abort.abort();return {msgs:[]}},send:async()=>{},getQr:async()=>{},qrStatus:async()=>{}} as unknown as IlinkPort;
  const runtime=new ParticipantRuntime(id,{botToken:'fake-token',botId:'fake-bot',userId:'fake-user',baseUrl:'https://example.test'},'',journal,ilink,bridge,()=>({...auth(),participant_id:id}),1000,()=>{pokes++;read=readFile(path,'utf8').then(JSON.parse)});
  await runtime.poll(abort.signal);assert.equal(pokes,id==='personal'&&success?1:0);if(read)assert.equal((await read).pending,undefined);assert.equal(Boolean(journal.data.pending),!success);
 }
});
test('startup/commit pokes coalesced, active or empty metadata cannot dispatch, duplicate tail not resent',async()=>{
 const s=new NoticeStore(':memory:',{site:SITE}),abort=new AbortController();let reads=0,sends=0;let current=meta({state:'active'});
 const c=new MailNoticeController({bridge:fakeBridge(async route=>{assert.equal(route,'mail-wake-state');reads++;return current}),auth,store:s,sendWake:async ({jobId})=>{assert.match(jobId,/^[0-9a-f-]{36}$/);sends++;return 'accepted'}});
 c.start(abort.signal);c.reconcile(abort.signal);await eventually(()=>Promise.resolve(reads),n=>n===1);assert.equal(sends,0);current=meta();c.poke(abort.signal);c.poke(abort.signal);await eventually(()=>Promise.resolve(sends),n=>n===1);c.poke(abort.signal);await eventually(()=>Promise.resolve(reads),n=>n>=3);await c.stop();assert.equal(sends,1);assert.equal(s.rows().filter(r=>r.state==='accepted').length,1);s.close();
});
test('pending human approval freezes newer tails',async()=>{
 const s=new NoticeStore(':memory:',{site:SITE});const abort=new AbortController();let calls=0;let current=meta();const c=new MailNoticeController({bridge:fakeBridge(async()=>current),auth,store:s,sendWake:async()=>{calls++;return 'needs_user'}});c.start(abort.signal);c.poke(abort.signal);await eventually(()=>Promise.resolve(s.rows().some(r=>r.state==='needs_user')),Boolean);current=meta({last_sequence:2,pending_count:2});c.poke(abort.signal);await c.stop();assert.equal(calls,1);s.close();
});
