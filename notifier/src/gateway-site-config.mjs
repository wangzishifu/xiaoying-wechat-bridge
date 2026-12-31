import {exact,fail,unb64} from './protocol.mjs';
import {siteId as PLANNED_SITE, audience as PLANNED_AUDIENCE} from "./instance.mjs";
export {PLANNED_SITE,PLANNED_AUDIENCE};
// The owner copies one public Site config value; the gateway HMAC stays a separate secret.
// No fallback to individually supplied legacy fields, no alternate generations or destinations.
export function parseGatewaySiteConfig(raw,secret){
 try{
  if(typeof raw!=='string'||raw.length>1024||typeof secret!=='string'||unb64(secret,32).length!==32)throw Error();
  const c=JSON.parse(raw),j=c?.public_jwk;
  // Accept the public-only JWK shape emitted by WebCrypto, normalizing metadata away.
  const required=['kty','crv','x','y'],allowed=[...required,'ext','key_ops'];
  const publicJwk=j&&typeof j==='object'&&!Array.isArray(j)&&required.every(k=>Object.hasOwn(j,k))&&Object.keys(j).every(k=>allowed.includes(k))&&(!Object.hasOwn(j,'ext')||j.ext===true)&&(!Object.hasOwn(j,'key_ops')||Array.isArray(j.key_ops)&&j.key_ops.length===1&&j.key_ops[0]==='verify');
  if(!exact(c,['site','audience','floor','public_jwk'])||c.site!==PLANNED_SITE||c.audience!==PLANNED_AUDIENCE||!Number.isSafeInteger(c.floor)||c.floor<0||Object.is(c.floor,-0)||!publicJwk||j.kty!=='EC'||j.crv!=='P-256'||unb64(j.x,32).length!==32||unb64(j.y,32).length!==32)throw Error();
  return {site:c.site,audience:c.audience,floor:c.floor,publicKey:{kty:j.kty,crv:j.crv,x:j.x,y:j.y},requireVerifiedArm:true};
 }catch{throw fail('notifier_unavailable',503)}
}
