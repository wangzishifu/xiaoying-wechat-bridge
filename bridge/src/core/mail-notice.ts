import { Database } from './database.ts';
import { requireValue } from './errors.ts';
import { cutoverEnabled,mailWakeFloor,type MailCutover } from './mail-cutover.ts';

const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const pos=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>0;
export const validMailId=(v:unknown):v is string=>typeof v==='string'&&uuid.test(v);
const markerKey=(site:string,id:string)=>`mail_wake_notice:${site}:${id}`;
const cutoffKey=(site:string)=>`mail_wake_cutover:${site}`;
export interface MailMarker extends MailCutover {site:string;session:string;head:number;tail:number;count:number;expires:number}
export interface MailScope extends MailCutover {site:string;notificationId:string;session:string}
const futureSkew=120000;
export function badTimePredicate(alias='m') {return `(${alias}.sequence<=? OR ${alias}.source_time_verified<>1 OR ${alias}.occurred_at<=? OR ${alias}.occurred_at>?)`;}
export function scopeValues(scope:MailCutover,now:number){return [scope.floor,scope.cutover_at,now+futureSkew];}
const cleanQueue=`NOT EXISTS(SELECT 1 FROM messages m WHERE m.participant_id='personal' AND m.status='pending' AND ${badTimePredicate()})`;
const healthy=`EXISTS(SELECT 1 FROM participants WHERE id='personal' AND enabled=1 AND sender IS NOT NULL AND status='ok')
  AND EXISTS(SELECT 1 FROM settings WHERE key='owner')
  AND EXISTS(SELECT 1 FROM gateway WHERE id='personal' AND protocol_version=3 AND status='ok' AND lease_until>?)
  AND NOT EXISTS(SELECT 1 FROM subscriptions WHERE state IN ('active','verifying'))`;
const exactPending=`(SELECT count(*) FROM messages WHERE participant_id='personal' AND status='pending')=?
  AND (SELECT min(sequence) FROM messages WHERE participant_id='personal' AND status='pending')=?
  AND (SELECT max(sequence) FROM messages WHERE participant_id='personal' AND status='pending')=?`;

function markerFrom(raw:string,site:string,now:number):MailMarker|null {
  let v:any;try{v=JSON.parse(raw)}catch{return null}
  if(!v||Object.keys(v).length!==8||v.site!==site||!validMailId(v.session)||!pos(v.head)||!pos(v.tail)||!pos(v.count)||v.tail<v.head||v.count>v.tail-v.head+1||!Number.isSafeInteger(v.floor)||v.floor<0||v.head<=v.floor||!pos(v.cutover_at)||!pos(v.expires)||v.expires<=now)return null;
  return {site,session:v.session,head:v.head,tail:v.tail,count:v.count,floor:v.floor,cutover_at:v.cutover_at,expires:v.expires};
}

/** Records only a genuine gateway two-phase candidate ID, before provider dispatch. No message contents. */
export async function recordMailNotice(db:Database,site:string,id:string,cut:MailCutover,m:{session:string;head:number;tail:number;count:number},gatewayId:string,leaseHash:string,now:number){
  requireValue(cutoverEnabled(site)&&validMailId(id)&&validMailId(m.session),'mail_notice_invalid',400);
  const v:MailMarker={site,...m,...cut,expires:now+86400000};
  // Recheck each predicate during a single conditional INSERT. The Worker owns job IDs/idempotency;
  // a repeated pre-dispatch offer may safely refresh an unclaimed marker for the same job.
  const r=await db.run(`INSERT INTO settings(key,value) SELECT ?,? WHERE ${healthy}
    AND EXISTS(SELECT 1 FROM gateway WHERE id='personal' AND gateway_id=? AND lease_hash=? AND lease_until>?)
    AND EXISTS(SELECT 1 FROM conversation WHERE id='personal' AND session_id=? AND state IN ('waking','wake_failed'))
    AND EXISTS(SELECT 1 FROM settings WHERE key=? AND json_extract(value,'$.floor')=? AND json_extract(value,'$.cutover_at')=?) AND ${exactPending} AND ${cleanQueue}
    ON CONFLICT(key) DO UPDATE SET value=excluded.value
      WHERE NOT EXISTS(SELECT 1 FROM conversation WHERE id='personal' AND mail_notice_id=?)`,
  [markerKey(site,id),JSON.stringify(v),now,gatewayId,leaseHash,now,m.session,cutoffKey(site),cut.floor,cut.cutover_at,m.count,m.head,m.tail,...scopeValues(cut,now),id]);
  requireValue(r.meta.changes===1,'mail_notice_stale');
}

export async function loadMailMarker(db:Database,site:string|undefined,id:unknown,now:number){
  if(!cutoverEnabled(site)||!validMailId(id))return null;
  const raw=await db.get(markerKey(site,id)),cut=await mailWakeFloor(db,site);
  if(!raw||!cut)return null;
  const m=markerFrom(raw,site,now);
  if(!m||m.floor!==cut.floor||m.cutover_at!==cut.cutover_at)return null;
  return {m,raw,cut,site,id};
}

export async function mailNoticeStatus(db:Database,site:string|undefined,id:unknown,now:number){
  const a=await loadMailMarker(db,site,id,now);if(!a)return {eligible:false as const};
  const {m,raw,cut}=a;
  const row=await db.one<{ok:number}>(`SELECT 1 AS ok WHERE ${healthy}
    AND EXISTS(SELECT 1 FROM conversation WHERE id='personal' AND session_id=? AND state IN ('waking','wake_failed'))
    AND EXISTS(SELECT 1 FROM settings WHERE key=? AND value=?) AND ${exactPending} AND ${cleanQueue}`,
  [now,m.session,markerKey(a.site,a.id),raw,m.count,m.head,m.tail,...scopeValues(cut,now)]);
  return row?{eligible:true as const,site:a.site,participant_id:'personal' as const,session_id:m.session,notification_id:a.id,pending_count:m.count,first_sequence:m.head,last_sequence:m.tail}: {eligible:false as const};
}

export async function claimMailNotice(db:Database,site:string|undefined,id:string,sessionId:string,consumer:string,leaseHash:string,leaseCipher:string,leaseUntil:number,now:number){
  const a=await loadMailMarker(db,site,id,now);requireValue(a&&a.m.session===sessionId,'mail_notice_unavailable');
  const {m,raw,cut}=a;
  await db.run(`UPDATE conversation SET state='active',consumer_id=?,lease_hash=?,lease_cipher=?,lease_until=?,mail_notice_id=?
    WHERE id='personal' AND session_id=? AND state IN ('waking','wake_failed') AND ${healthy}
    AND EXISTS(SELECT 1 FROM settings WHERE key=? AND value=?)
    AND EXISTS(SELECT 1 FROM settings WHERE key=? AND json_extract(value,'$.floor')=? AND json_extract(value,'$.cutover_at')=?) AND ${exactPending} AND ${cleanQueue}`,
  [consumer,leaseHash,leaseCipher,leaseUntil,id,sessionId,now,markerKey(a.site,a.id),raw,cutoffKey(a.site),cut.floor,cut.cutover_at,m.count,m.head,m.tail,...scopeValues(cut,now)]);
}

/** A mail lease can continue with newly arrived verified post-cutover messages, never an old/unknown prefix. */
export async function mailScope(db:Database,site:string|undefined,id:string,sessionId:string,now:number):Promise<MailScope>{
  const a=await loadMailMarker(db,site,id,now);requireValue(a&&a.m.session===sessionId,'mail_notice_unavailable');
  const row=await db.one<{ok:number}>(`SELECT 1 AS ok WHERE ${cleanQueue} AND NOT EXISTS(SELECT 1 FROM subscriptions WHERE state IN ('active','verifying'))`,scopeValues(a.cut,now));
  requireValue(row,'mail_queue_not_eligible');
  return {...a.cut,site:a.site,session:sessionId,notificationId:id};
}
