import { Database } from './database.ts';
import { requireValue } from './errors.ts';
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
interface Row {gateway_lease_until:number; gateway_status:string; protocol_version:number; bound:number; participant_status:string|null; session_id:string|null; state:string|null; lease_until:number|null; session_created:number|null; pending_count:number; first_sequence:number|null; last_sequence:number|null; oldest_source_at:number|null; newest_source_at:number|null; unverified_count:number; live_subscriptions:number; open_jobs:number; max_sequence:number}
export async function personalMailWakeSnapshot(db:Database,site:string|undefined,gatewayId:string,leaseHash:string,maxSessionMs:number) {
 requireValue(site && uuid.test(site),'mail_wake_state_disabled',404);
 const observed=Date.now();
 const row=await db.one<Row>(`SELECT CASE WHEN p.id='personal' AND p.enabled=1 AND p.sender IS NOT NULL AND EXISTS (SELECT 1 FROM settings WHERE key='owner') THEN 1 ELSE 0 END AS bound,g.lease_until AS gateway_lease_until,g.status AS gateway_status,g.protocol_version,p.status AS participant_status,
 c.session_id,c.state,c.lease_until,c.created_at AS session_created,count(m.sequence) AS pending_count,min(m.sequence) AS first_sequence,max(m.sequence) AS last_sequence,
 min(m.occurred_at) AS oldest_source_at,max(m.occurred_at) AS newest_source_at,coalesce(sum(CASE WHEN m.sequence IS NOT NULL AND m.source_time_verified<>1 THEN 1 ELSE 0 END),0) AS unverified_count,
 (SELECT count(*) FROM subscriptions WHERE state IN ('active','verifying')) AS live_subscriptions,
 (SELECT count(*) FROM jobs WHERE COALESCE(participant_id,'personal')='personal' AND ((kind='reply' AND state IN ('ready','preparing','sending','unknown','failed')) OR (kind='webhook' AND state IN ('ready','sending')))) AS open_jobs,
 (SELECT coalesce(max(sequence),0) FROM messages WHERE participant_id='personal') AS max_sequence
 FROM gateway g LEFT JOIN participants p ON p.id='personal' AND p.enabled=1 AND p.sender IS NOT NULL
 LEFT JOIN conversation c ON c.id=p.id LEFT JOIN messages m ON m.participant_id=p.id AND m.status='pending'
 WHERE g.id='personal' AND g.gateway_id=? AND g.lease_hash=? AND g.lease_until>?
 GROUP BY g.id,g.lease_until,g.status,g.protocol_version,p.id,p.status,c.session_id,c.state,c.lease_until,c.created_at`,[gatewayId,leaseHash,observed]);
 requireValue(row,'gateway_lease_invalid');
 const bound=row.bound===1;
 const expired=row.state==='active' && (Number(row.lease_until)<=observed || Number(row.session_created)+maxSessionMs<=observed);
 return {gatewayLeaseUntil:row.gateway_lease_until,healthy:row.gateway_status==='ok'&&row.protocol_version===3&&row.participant_status==='ok',oldestSourceAt:row.oldest_source_at,newestSourceAt:row.newest_source_at,unverifiedCount:row.unverified_count,liveSubscriptions:row.live_subscriptions,openJobs:row.open_jobs,maxSequence:row.max_sequence,meta:{version:1 as const,site,participant_id:'personal' as const,bound,pending_count:bound?row.pending_count:0,first_sequence:bound?row.first_sequence:null,last_sequence:bound?row.last_sequence:null,session_id:bound?row.session_id:null,state:bound?(expired?'expired':row.state):null,observed_at:observed}};
}

export async function personalMailWakeState(...args:Parameters<typeof personalMailWakeSnapshot>){return (await personalMailWakeSnapshot(...args)).meta;}
