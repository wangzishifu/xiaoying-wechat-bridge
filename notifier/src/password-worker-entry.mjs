// Owner-operated Cloudflare host. No agent-deployment or browser access once real credentials are added.
// Password mode is explicit and separate from the old Passkey state. Gateway remains off until separately configured.
import {createPasswordBoundary,sqlitePasswordStore,validPasswordRecord} from './password-boundary.mjs';
import {createOwnerRouter} from './owner-router.mjs';
import {passwordAssets} from './password-ui.mjs';
import {probeMcpList} from './core.mjs';
import {IntegratedGate} from './gate-integrated.mjs';
import {ReconciliationArm,armConfigTag} from './reconciliation-arm.mjs';
import {parseGatewaySiteConfig,PLANNED_SITE as plannedSite,PLANNED_AUDIENCE as plannedAudience} from './gateway-site-config.mjs';
import {CipherStore} from './cipher-store.mjs';
import {createProvider} from './provider.mjs';
import {createService} from './service.mjs';
import {openVault,validateWebConfig,createOwnerAuthority,authorizeAccessTokenLease} from './cloud-auth.mjs';
import {UUID,exact,fail,json,boundedBody,parseJson,verifyGateway} from './protocol.mjs';
import { origin, owner } from "./instance.mjs";
const adminPaths=new Set(['GET /admin','GET /admin/app.js','GET /admin/app.css','GET /admin/status','GET /admin/oauth/callback','POST /admin/password/login','POST /admin/session/refresh','POST /admin/logout','POST /admin/action/preview','POST /admin/action/options','POST /admin/action/commit','POST /admin/approval/present','POST /admin/mcp-check']);
const setupPaths=new Set(['GET /admin','GET /admin/app.js','GET /admin/app.css','GET /admin/status','POST /admin/password/login','POST /admin/session/refresh','POST /admin/logout']);
const enabled=e=>e.PASSWORD_OWNER_ENABLED==='true'&&validPasswordRecord(e.OWNER_PASSWORD_RECORD);
const gmail=e=>enabled(e)&&e.GMAIL_SETUP_ENABLED==='true';
const gateway=e=>gmail(e)&&e.GATEWAY_READY==='true'&&e.MCP_SEND_ENABLED==='true';
const gatewayPaths=['/v1/challenge','/v1/wake','/v1/readiness-challenge','/v1/readiness'];
const testAllowed=e=>gmail(e)&&e.MCP_SEND_ENABLED==='true';
const no=()=>json({error:'route_unavailable'},404);
function siteConfig(e){
 // Disabled mode has no signing or verification key. Gateway outer route is OFF.
 if(!gateway(e))return {origin,site:plannedSite,audience:plannedAudience,publicKey:null};
 return {origin,...parseGatewaySiteConfig(e.GATEWAY_SITE_CONFIG,e.GATEWAY_WAKE_HMAC_KEY)}
}
const error=e=>json({error:e?.safeCode??'notifier_unavailable'},Number.isInteger(e?.status)&&e.status>=400&&e.status<=599?e.status:503);
function adminPath(req){const u=new URL(req.url);return u.origin===origin&&!u.username&&!u.password&&!u.hash&&(!u.search||req.method==='GET'&&u.pathname==='/admin/oauth/callback')&&adminPaths.has(req.method+' '+u.pathname)}
export class Notifier {
 constructor(ctx,env){this.env=env;this.ctx=ctx;this.role=ctx.id.toString()===env.NOTIFIER.idFromName('notifier-v1').toString();
  if(!this.role||!enabled(env))return;
  this.ready=ctx.blockConcurrencyWhile(async()=>{
   const sql=ctx.storage.sql,tx=fn=>ctx.storage.transactionSync(fn);
   let service;const authStore=sqlitePasswordStore(sql,tx);const admin=await createPasswordBoundary({origin,ownerEmail:owner,record:env.OWNER_PASSWORD_RECORD,store:authStore,currentFingerprint:(a,b)=>service?.fingerprint?.(a,b)});
   if(gmail(env)){
    const config=siteConfig(env),store=new CipherStore(sql,tx),vault=await openVault(env.VAULT_KEY);
    const google=validateWebConfig({clientId:env.GOOGLE_CLIENT_ID,clientSecret:env.GOOGLE_CLIENT_SECRET,ownerEmail:owner,adminOrigin:origin,redirectUri:origin+'/admin/oauth/callback'});
    const provider=createProvider({store,vault,config:google,enabled:testAllowed(env)});
    this.gate=new IntegratedGate(sql,tx,{config,store,vault,provider});
    if(gateway(env)){const tag=await armConfigTag(config,env.GATEWAY_WAKE_HMAC_KEY);this.armCoordinator=new ReconciliationArm({sql,tx,gate:this.gate,store,vault,ownerState:authStore,config:{...config,tag}});this.gate.attachArmCoordinator(this.armCoordinator)}
    this.checkMcp=async req=>{await admin.verifyTrustedOwner({request:req},{action:'owner:diagnose',origin,requireUserVerification:false});let input;try{input=parseJson(await boundedBody(req))}catch{return no()}if(!exact(input,[]))return no();
     sql.exec('CREATE TABLE IF NOT EXISTS owner_mcp_probe(id INTEGER PRIMARY KEY CHECK(id=1),at INTEGER NOT NULL)');const now=Date.now();const go=tx(()=>{const old=sql.exec('SELECT at FROM owner_mcp_probe WHERE id=1').toArray()[0];if(old&&now-old.at<60000)return false;sql.exec('INSERT INTO owner_mcp_probe VALUES(1,?) ON CONFLICT(id) DO UPDATE SET at=excluded.at',now);return true});if(!go)return json({status:'probe_rate_limit'},429);
     let lease;try{lease=await authorizeAccessTokenLease({config:google,store,vault})}catch(e){return json({status:'google_token_refresh_failed'})}
     return json(await probeMcpList(lease.token))};
    // Owner password rotation invalidates sessions and disarms a previously armed gate; preserve unresolved holds.
    sql.exec('CREATE TABLE IF NOT EXISTS wake_owner_credential_epoch(id INTEGER PRIMARY KEY CHECK(id=1),epoch TEXT NOT NULL)');
    tx(()=>{const e=authStore.read().epoch,prior=sql.exec('SELECT epoch FROM wake_owner_credential_epoch WHERE id=1').toArray()[0];if(!prior||prior.epoch!==e){sql.exec("UPDATE wake_controls SET armed=0,paused=CASE WHEN armed=1 THEN 1 ELSE paused END,hold=CASE WHEN armed=1 THEN COALESCE(hold,'owner_credential_rotated') ELSE hold END,epoch=epoch+1 WHERE id=1 AND armed=1");sql.exec('INSERT INTO wake_owner_credential_epoch VALUES(1,?) ON CONFLICT(id) DO UPDATE SET epoch=excluded.epoch',e)}});
    const authority=createOwnerAuthority(google,admin.verifyTrustedOwner,'random-owner-password');
    const real=await createService({gate:this.gate,store,vault,config:google,authority,sql,tx,enabled:true,sendAllowed:testAllowed(env),armAllowed:gateway(env),allowDistinctManual:true,armCoordinator:this.armCoordinator??null});
    // Arming is separately prohibited until the real Site attestation and gateway are configured.
    service={...real,preview:async(req,input)=>{if(input?.kind==='arm'&&!gateway(env))throw fail('gateway_not_configured',409);return real.preview(req,input)},status:async req=>{const s=await real.status(req);return {...s,canArm:gateway(env)&&s.canArm}}};
   } else {
    service={status:async req=>{await admin.verifyTrustedOwner({request:req},{action:'owner:status',binding:'',origin,requireUserVerification:false});return {armed:false,paused:false,grantConfigured:false,sendAllowed:false,canArm:false,hold:null,manualTest:null,pendingApproval:null}}};
   }
   this.router=createOwnerRouter({origin,admin,service,passwordAuth:true,assets:passwordAssets(gmail(env))});
  });
 }
 async fetch(req){try{
  if(!this.role||!enabled(this.env))return no();await this.ready;const u=new URL(req.url);
  if(adminPath(req)){if(!gmail(this.env)&&!setupPaths.has(req.method+' '+u.pathname))return no();if(u.pathname==='/admin/mcp-check')return this.checkMcp?await this.checkMcp(req):no();return this.router(req)}
  if(!gateway(this.env)||!this.gate||u.origin!=='https://internal.notifier'||req.method!=='POST'||u.search||!gatewayPaths.includes(u.pathname))return no();
  const wrapped=await req.json();if(!exact(wrapped,['auth','body'])||!exact(wrapped.auth,['nonce','ts']))throw fail('bad_internal_request');
  if(u.pathname==='/v1/readiness-challenge'||u.pathname==='/v1/readiness'){if(!this.armCoordinator)return no();return json(u.pathname==='/v1/readiness-challenge'?this.armCoordinator.issue(wrapped.auth,wrapped.body):await this.armCoordinator.submit(wrapped.auth,wrapped.body))}
  return json(u.pathname==='/v1/challenge'?this.gate.issue(wrapped.auth,wrapped.body):await this.gate.submit(wrapped.auth,wrapped.body));
 }catch(e){return error(e)}}
}
export default {async fetch(req,env){try{
 const u=new URL(req.url);if(u.origin!==origin||u.username||u.password||u.hash)return no();
 if(req.method==='GET'&&req.url===origin+'/health')return json({ok:true,mode:'owner-password',revision:'1226-password-v8-verified-personal-arm'});
 if(adminPath(req)){if(!enabled(env)||!gmail(env)&&!setupPaths.has(req.method+' '+u.pathname))return no();return env.NOTIFIER.get(env.NOTIFIER.idFromName('notifier-v1')).fetch(req)}
 if(!gateway(env)||req.method!=='POST'||u.search||!gatewayPaths.includes(u.pathname))return no();
 const c=siteConfig(env),raw=await boundedBody(req),auth=await verifyGateway(req,raw,env.GATEWAY_WAKE_HMAC_KEY,Date.now()),body=parseJson(raw);
 if(['/v1/challenge','/v1/readiness-challenge'].includes(u.pathname)&&(!exact(body,['site'])||body.site!==c.site))throw fail('bad_challenge_request');
 if(['/v1/wake','/v1/readiness'].includes(u.pathname)&&!exact(body,['payload','signature']))throw fail('bad_wake_request');
 return env.NOTIFIER.get(env.NOTIFIER.idFromName('notifier-v1')).fetch('https://internal.notifier'+u.pathname,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({auth,body})});
 }catch(e){return error(e)}}};
