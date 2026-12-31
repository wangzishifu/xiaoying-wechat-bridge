import {test} from 'node:test';
import assert from 'node:assert/strict';
import {fixture,message} from './helpers.ts';
import {personalMailWakeState} from '../src/core/mail-wake-state.ts';
import {Database} from '../src/core/database.ts';
import {hash} from '../src/core/security.ts';
const SITE='11111111-1111-4111-8111-111111111111';
test('requires enabled config, bearer and live gateway lease',async t=>{
 const off=await fixture(t);await off.start();assert.equal((await off.service('mail-wake-state')).status,404);
 const c=await fixture(t,{MAIL_WAKE_SITE_ID:SITE});await c.start();
 assert.equal((await c.service('mail-wake-state',{},false)).status,401);assert.equal((await c.service('mail-wake-state',{lease_token:'bad'})).status,409);assert.equal((await c.service('mail-wake-state',{gateway_id:'other'})).status,409);assert.equal((await c.service('mail-wake-state',{participant_id:'other'})).status,400);assert.equal((await c.service('mail-wake-state')).body.pending_count,0);
 await c.run('UPDATE gateway SET lease_until=0');assert.equal((await c.service('mail-wake-state')).status,409);
});
test('atomic snapshot exposes only committed personal pending count/head/tail',async t=>{
 const c=await fixture(t,{MAIL_WAKE_SITE_ID:SITE});await c.start();await c.run("INSERT INTO participants(id,display_name,sender,bot_id,created_at,updated_at) VALUES('other','OTHER_SECRET','other-wechat','other-bot',?,?)",[Date.now(),Date.now()]);
 assert.equal((await c.service('ingest',{participant_id:'other',messages:[message('other','OTHER_TEXT',{sender:'other-wechat'})],cursor:'o1',previous_cursor:''})).status,200);assert.equal((await c.service('mail-wake-state')).body.pending_count,0);
 const [ing,concurrent]=await Promise.all([c.ingest([message('mine','PRIVATE_TEST_TEXT'),message('mine2','PRIVATE_TEST_TEXT_2')],'p1'),c.service('mail-wake-state')]);assert.equal(ing.status,200);assert.equal(concurrent.status,200);if(concurrent.body.pending_count)assert.equal(concurrent.body.pending_count,2);
 const snap=(await c.service('mail-wake-state')).body;assert.equal(snap.bound,true);assert.equal(snap.participant_id,'personal');assert.equal(snap.site,SITE);assert.equal(snap.pending_count,2);assert.equal(snap.first_sequence,2);assert.equal(snap.last_sequence,3);assert.equal(snap.state,'waking');assert.deepEqual(Object.keys(snap).sort(),['bound','first_sequence','last_sequence','observed_at','participant_id','pending_count','session_id','site','state','version'].sort());assert.doesNotMatch(JSON.stringify(snap),/PRIVATE_TEST|OTHER_|context|cursor|sender|lease_token/);
 assert.equal((await c.ingest([message('mine'),message('mine2')],'p1')).status,200);assert.equal((await c.service('mail-wake-state')).body.pending_count,2);assert.deepEqual(await c.rows('SELECT state FROM subscriptions'),[]);assert.deepEqual(await c.rows('SELECT id FROM jobs'),[]);await c.run("UPDATE participants SET enabled=0 WHERE id='personal'");const off=(await c.service('mail-wake-state')).body;assert.equal(off.bound,false);assert.equal(off.pending_count,0);assert.equal(off.session_id,null);
});
test('expired active lease safe, existing tick rotates same pending tail, old gateway lease rejected atomically',async t=>{
 const c=await fixture(t,{MAIL_WAKE_SITE_ID:SITE});await c.start();await c.ingest([message('mine')],'p1');const first=(await c.service('mail-wake-state')).body;await c.session();assert.equal((await c.service('mail-wake-state')).body.state,'active');await c.run("UPDATE conversation SET lease_until=0 WHERE id='personal'");assert.equal((await c.service('mail-wake-state')).body.state,'expired');assert.equal((await c.service('tick')).status,200);const rotated=(await c.service('mail-wake-state')).body;assert.notEqual(rotated.session_id,first.session_id);assert.equal(rotated.state,'waking');assert.equal(rotated.last_sequence,first.last_sequence);
 const h=await hash(c.gateway.lease_token);const db=new Database(await c.db() as unknown as D1Database);assert.equal((await c.service('lease',{protocol_version:3})).status,200);await assert.rejects(()=>personalMailWakeState(db,SITE,c.gateway.gateway_id,h,3600000),/gateway_lease_invalid/);
});
