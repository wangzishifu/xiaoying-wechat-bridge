import {test} from 'node:test';
import assert from 'node:assert/strict';
import {fixture,message} from './helpers.ts';
const SITE='11111111-1111-4111-8111-111111111111', AUD='synthetic-test';
const {verifyAttestation}=await import(new URL('../../notifier/src/protocol.mjs',import.meta.url).href);
const ownerHeaders={'oai-authenticated-user-id':'owner',Origin:'http://bridge.test'};
const fresh=(id:string,text='new')=>message(id,text,{occurred_at:Date.now()+50,source_time_verified:true});
async function make(t:Parameters<typeof fixture>[0],floor='0'){
 const c=await fixture(t,{MAIL_WAKE_SITE_ID:SITE,MAIL_WAKE_ATTEST_ENABLED:'true',MAIL_WAKE_AUDIENCE:AUD});
 await c.start();
 if(floor==='1'){await c.ingest([message('old-fixture','SYNTHETIC_HISTORICAL')],'old');await c.run("UPDATE messages SET status='replied' WHERE participant_id='personal'");await c.run("UPDATE conversation SET state='ended',lease_until=0 WHERE id='personal'");}
 const before=await c.post('/api/admin/mail-cutover-preview',{},ownerHeaders);assert.equal(before.body.ready,false);
 await c.run('UPDATE gateway SET lease_until=0');
 const pre=await c.post('/api/admin/mail-cutover-preview',{},ownerHeaders);assert.equal(pre.body.ready,true);assert.equal(pre.body.floor,Number(floor));
 const r=await c.post('/api/admin/mail-cutover-commit',{expected_floor:pre.body.floor,confirm:true},ownerHeaders);assert.equal(r.status,200);assert.equal(r.body.public_jwk.d,undefined);assert.deepEqual(r.body.gateway_site_config,{site:SITE,audience:AUD,floor:Number(floor),public_jwk:r.body.public_jwk});assert.doesNotMatch(JSON.stringify(r.body),/private_cipher|SYNTHETIC_HISTORICAL/);
 const l=await c.service('lease',{protocol_version:3});assert.equal(l.status,200);c.gateway.lease_token=l.body.lease_token;
 const cfg={site:SITE,audience:AUD,publicKey:r.body.public_jwk};
 const proof=(extra={})=>c.service('mail-wake-attestation',{challenge:crypto.randomUUID(),...extra});
 return {c,cfg,proof,cut:r.body.cutover_at}
}
test('actual Site proof verifies in notifier with exact public key and metadata only',async t=>{
 const {c,cfg,proof}=await make(t);
 assert.equal((await proof()).status,409);
 await c.ingest([fresh('one','SYNTHETIC_PRIVATE_TEXT')],'p1');
 const ch=crypto.randomUUID(),r=await proof({challenge:ch});
 assert.equal(r.status,200);assert.deepEqual(Object.keys(r.body).sort(),['payload','signature']);
 const v=await verifyAttestation(r.body,cfg,Date.now());
 assert.equal(v.challenge,ch);assert.equal(v.head,v.tail);assert.equal(v.count,1);
 assert.equal(v.site,SITE);assert.equal(JSON.parse(Buffer.from(r.body.payload,'base64url').toString())[6],'personal');assert.ok(v.exp-v.iat<=8000);
 assert.doesNotMatch(Buffer.from(r.body.payload,'base64url').toString(),/SYNTHETIC_PRIVATE_TEXT|sender|lease_token|cursor/);
 await assert.rejects(()=>verifyAttestation(r.body,cfg,v.exp+1));
 await assert.rejects(()=>verifyAttestation(r.body,{...cfg,audience:'wrong'},Date.now()));
 await assert.rejects(()=>verifyAttestation({...r.body,signature:Buffer.alloc(64).toString('base64url')},cfg,Date.now()));
 await c.ingest([fresh('two')],'p2','p1');
 const n=await proof(),vv=await verifyAttestation(n.body,cfg,Date.now());
 assert.equal(vv.count,2);assert.notEqual(vv.tail,v.tail);
});
test('signer refuses unauthorized participant, stale gateway, active session and old cutover prefix',async t=>{
 const a=await make(t);const {c,proof}=a;
 await c.ingest([fresh('one')],'p1');assert.equal((await proof({participant_id:'other'})).status,400);
 assert.equal((await proof({lease_token:'bad'})).status,409);
 assert.equal((await proof({challenge:'invalid'})).status,400);
 await c.session();assert.equal((await proof()).status,409);
 await c.run('UPDATE gateway SET lease_until=0');assert.equal((await proof()).status,409);
 const b=await make(t,'1');await b.c.ingest([message('late-old','old',{occurred_at:b.cut-1,source_time_verified:true})],'p1','old');assert.equal((await b.proof()).status,409);
 await b.c.ingest([fresh('new')],'p2','p1');assert.equal((await b.proof()).status,409);
});
test('signer default disabled; no pending proof without owner binding',async t=>{
 const off=await fixture(t,{MAIL_WAKE_SITE_ID:SITE});await off.start();assert.equal((await off.service('mail-wake-attestation',{challenge:crypto.randomUUID()})).status,404);
 const {c,proof}=await make(t);await c.ingest([fresh('one')],'p1');
 await c.run("DELETE FROM settings WHERE key='owner'");assert.equal((await proof()).status,409);
});
test('signed readiness and exact auto marker: manual notification cannot claim; late unknown timestamp stops scoped read',async t=>{
 const {c,cfg,proof,cut}=await make(t);
 const challenge=crypto.randomUUID(),r=await c.service('mail-readiness-attestation',{participant_id:'personal',challenge});assert.equal(r.status,200);
 const bytes=Buffer.from(r.body.payload,'base64url'),data=JSON.parse(bytes.toString()),key=await crypto.subtle.importKey('jwk',cfg.publicKey,{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
 assert.deepEqual([data[0],data[1],data[2],data[3],data[6],data[7],data[8]],['wechat-mail-ready-v1',AUD,SITE,challenge,'personal',0,'ready']);assert.ok(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,Uint8Array.from(Buffer.from(r.body.signature,'base64url')),Uint8Array.from(bytes)));
 await c.ingest([fresh('eligible','SYNTHETIC_POST_CUTOVER')],'new');assert.equal((await c.service('mail-readiness-attestation',{participant_id:'personal',challenge:crypto.randomUUID()})).status,409);
 const manual=crypto.randomUUID(),jobId=crypto.randomUUID();assert.equal((await c.ok('wechat_mail_wake_status',{notification_id:manual})).eligible,false);
 assert.equal((await proof({job_id:jobId})).status,200);const status=await c.ok('wechat_mail_wake_status',{notification_id:jobId});assert.equal(status.eligible,true);
 assert.equal((await c.tool('wechat_mail_confirm_session',{notification_id:manual,session_id:status.session_id,consumer_id:'fake'})).isError,true);
 const s=await c.ok('wechat_mail_confirm_session',{notification_id:jobId,session_id:status.session_id,consumer_id:'mail-test'}),auth={session_id:s.session_id,lease_token:s.lease_token};
 assert.equal((await c.ok('wechat_read_messages',auth)).messages[0].text,'SYNTHETIC_POST_CUTOVER');
 await c.ingest([message('late','SYNTHETIC_NOT_FOR_MAIL',{occurred_at:cut-1,source_time_verified:false})],'late','new');
 const blocked=await c.tool('wechat_read_messages',auth);assert.equal(blocked.isError,true);assert.doesNotMatch(JSON.stringify(blocked),/SYNTHETIC_NOT_FOR_MAIL/);
});
test('owner cutoff is once-only, no rebase or commit with active gateway/pending',async t=>{
 const {c}=await make(t);assert.equal((await c.post('/api/admin/mail-cutover-commit',{expected_floor:0,confirm:true},ownerHeaders)).status,409);
 const preview=await c.post('/api/admin/mail-cutover-preview',{},ownerHeaders);assert.equal(preview.body.committed.floor,0);assert.equal(preview.body.committed.public_jwk.d,undefined);
 const other=await c.post('/api/admin/mail-cutover-preview',{}, {...ownerHeaders,'oai-authenticated-user-id':'stranger'});assert.equal(other.status,403);
});
test('mail-scoped idempotency cannot open or reuse a reply from another session or participant',async t=>{
 const {c,proof}=await make(t);await c.ingest([fresh('eligible')],'new');
 const jobId=crypto.randomUUID();assert.equal((await proof({job_id:jobId})).status,200);
 const status=await c.ok('wechat_mail_wake_status',{notification_id:jobId});
 const s=await c.ok('wechat_mail_confirm_session',{notification_id:jobId,session_id:status.session_id,consumer_id:'mail-test'});
 const auth={session_id:s.session_id,lease_token:s.lease_token};
 const message=(await c.ok('wechat_read_messages',auth)).messages[0];
 const args={...auth,message_ids:[message.sequence],text:'synthetic reply',idempotency_key:'same-key',wait_ms:0};
 const first=await c.ok('wechat_send_reply',args);assert.equal((await c.ok('wechat_send_reply',args)).reply_id,first.reply_id);
 // Intentionally invalid ciphertext: rejection must happen before any vault read.
 await c.run("UPDATE jobs SET session_id='old-session',payload_cipher='invalid' WHERE id=?",[first.reply_id]);
 assert.equal((await c.tool('wechat_send_reply',args)).structuredContent.error,'idempotency_conflict');
 await c.run("UPDATE jobs SET session_id=?,participant_id=NULL WHERE id=?",[s.session_id,first.reply_id]);
 assert.equal((await c.tool('wechat_send_reply',args)).structuredContent.error,'idempotency_conflict');
});
