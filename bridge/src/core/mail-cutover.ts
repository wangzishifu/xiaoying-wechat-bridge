import { Database } from './database.ts';
import { requireValue } from './errors.ts';
import type {Vault} from './security.ts';

const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
export const cutoverEnabled=(site:unknown):site is string=>typeof site==='string'&&uuid.test(site);
const key=(site:string)=>`mail_wake_cutover:${site}`;
const nonnegative=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0;
interface Row { floor:number; pending:number; bound:number; gateway_online:number; session_active:number; open_jobs:number; live_subscriptions:number; committed:string|null }
export interface MailCutover {floor:number;cutover_at:number}
interface CutoverRecord extends MailCutover {public_jwk:JsonWebKey;private_cipher:string}
const snapshotSql=`SELECT
  COALESCE((SELECT max(sequence) FROM messages WHERE participant_id='personal'),0) AS floor,
  (SELECT count(*) FROM messages WHERE participant_id='personal' AND status='pending') AS pending,
  EXISTS(SELECT 1 FROM participants WHERE id='personal' AND enabled=1 AND sender IS NOT NULL) AS bound,
  EXISTS(SELECT 1 FROM gateway WHERE id='personal' AND lease_until>?) AS gateway_online,
  EXISTS(SELECT 1 FROM conversation WHERE id='personal' AND state='active' AND lease_until>?) AS session_active,
  (SELECT count(*) FROM jobs WHERE COALESCE(participant_id,'personal')='personal' AND ((kind='reply' AND state IN ('ready','preparing','sending','unknown','failed')) OR (kind='webhook' AND state IN ('ready','sending')))) AS open_jobs,
  (SELECT count(*) FROM subscriptions WHERE state IN ('active','verifying')) AS live_subscriptions,
  (SELECT value FROM settings WHERE key=?) AS committed`;

function publicKey(j:any):j is JsonWebKey {return !!j&&j.kty==='EC'&&j.crv==='P-256'&&typeof j.x==='string'&&typeof j.y==='string'&&!j.d;}
function parseCutover(raw:string):CutoverRecord {
  let m:any;try{m=JSON.parse(raw)}catch{m=null}
  requireValue(m&&typeof m==='object'&&!Array.isArray(m)&&Object.keys(m).length===4&&nonnegative(m.floor)&&nonnegative(m.cutover_at)&&m.cutover_at>0&&publicKey(m.public_jwk)&&typeof m.private_cipher==='string','mail_cutover_invalid',503);
  return {floor:m.floor,cutover_at:m.cutover_at,public_jwk:m.public_jwk,private_cipher:m.private_cipher};
}
export async function mailWakeFloor(db:Database,site:string):Promise<MailCutover|null>{
  requireValue(cutoverEnabled(site),'mail_cutover_disabled',404);
  const raw=await db.get(key(site));
  if(raw===null)return null;
  const r=parseCutover(raw);return {floor:r.floor,cutover_at:r.cutover_at};
}
export async function mailWakeSigningKey(db:Database,site:string,vault:Vault){
  const raw=await db.get(key(site));requireValue(raw,'mail_cutover_required');const r=parseCutover(raw);
  try{const v=await vault.open<{site:string;jwk:JsonWebKey}>(r.private_cipher),j=v.jwk;
    requireValue(v.site===site&&j.kty==='EC'&&j.crv==='P-256'&&j.x===r.public_jwk.x&&j.y===r.public_jwk.y&&typeof j.d==='string','mail_attest_unavailable',503);
    return await crypto.subtle.importKey('jwk',j,{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
  }catch{requireValue(false,'mail_attest_unavailable',503);}
}

export async function cutoverPreview(db:Database,site:string|undefined,now:number){
  requireValue(cutoverEnabled(site),'mail_cutover_disabled',404);
  const row=await db.one<Row>(snapshotSql,[now,now,key(site)]);
  requireValue(row&&nonnegative(row.floor)&&nonnegative(row.pending),'mail_cutover_unavailable',503);
  const record=row.committed===null?null:parseCutover(row.committed);
  const committed=record?{floor:record.floor,cutover_at:record.cutover_at,public_jwk:record.public_jwk}:null;
  const ready=committed===null&&row.bound===1&&row.pending===0&&!row.gateway_online&&!row.session_active&&!row.open_jobs&&!row.live_subscriptions;
  return {site,floor:row.floor,pending:row.pending,bound:row.bound===1,gateway_online:!!row.gateway_online,session_active:!!row.session_active,
    open_jobs:row.open_jobs,live_subscriptions:row.live_subscriptions,committed,ready,observed_at:now};
}

export async function cutoverCommit(db:Database,site:string|undefined,input:Record<string,unknown>,now:number,vault:Vault){
  requireValue(cutoverEnabled(site),'mail_cutover_disabled',404);
  requireValue(Object.keys(input).length===2&&input.confirm===true&&nonnegative(input.expected_floor),'mail_cutover_confirmation_required',400);
  // One conditional INSERT is indivisible. No SELECT of body, update/skip/delete of messages,
  // or rebase of an already-committed installation. New inbound after the cut is above it.
  const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const public_jwk=await crypto.subtle.exportKey('jwk',pair.publicKey),jwk=await crypto.subtle.exportKey('jwk',pair.privateKey);
  const private_cipher=await vault.seal({site,jwk}),commitNow=Date.now();
  const cutover={floor:input.expected_floor,cutover_at:commitNow,public_jwk,private_cipher};
  const r=await db.run(`INSERT INTO settings(key,value)
    SELECT ?,? WHERE
      EXISTS(SELECT 1 FROM settings WHERE key='owner')
      AND EXISTS(SELECT 1 FROM participants WHERE id='personal' AND enabled=1 AND sender IS NOT NULL)
      AND COALESCE((SELECT max(sequence) FROM messages WHERE participant_id='personal'),0)=?
      AND NOT EXISTS(SELECT 1 FROM messages WHERE participant_id='personal' AND status='pending')
      AND NOT EXISTS(SELECT 1 FROM gateway WHERE id='personal' AND lease_until>?)
      AND NOT EXISTS(SELECT 1 FROM conversation WHERE id='personal' AND state='active' AND lease_until>?)
      AND NOT EXISTS(SELECT 1 FROM jobs WHERE COALESCE(participant_id,'personal')='personal' AND ((kind='reply' AND state IN ('ready','preparing','sending','unknown','failed')) OR (kind='webhook' AND state IN ('ready','sending'))))
      AND NOT EXISTS(SELECT 1 FROM subscriptions WHERE state IN ('active','verifying'))
    ON CONFLICT(key) DO NOTHING`,[key(site),JSON.stringify(cutover),input.expected_floor,commitNow,commitNow]);
  requireValue(r.meta.changes===1,'mail_cutover_stale_or_blocked');
  return {site,floor:cutover.floor,cutover_at:cutover.cutover_at,public_jwk,committed:true};
}
