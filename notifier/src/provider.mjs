/* Actual MCP transport is disabled by default; tests inject fake dependencies. */
import {sendWake,googleCall,uuid,SafeError} from "./core.mjs";
import {authorizeAccessTokenLease} from "./cloud-auth.mjs";
class AwaitFresh extends Error{}
export function createProvider({store,vault,config,enabled=false,fetchImpl=globalThis.fetch,authorizeLease,call}){
 let cached=null;
 const obtain=async()=>{
  if(cached&&cached.expiresAt>Date.now()+1000&&store.getSync("grant:google")===cached.grantCipher)return cached;
  cached=authorizeLease?await authorizeLease():await authorizeAccessTokenLease({config,store,vault,fetchImpl});
  return cached;
 };
 const callProvider=call||((token,req)=>googleCall(token,req,fetchImpl));
 return async function provider({jobId,mode="notify",choice,beforeDispatch,manualConfirmed=false}){
  if(!enabled||!uuid(jobId))return {status:"blocked",final:null};
  const key="job:"+jobId;
  let expected=await store.get(key),old=expected?await vault.open(key,expected):null,lease,final=null,crossed=false,called=false;
  if(old&&["accepted","unknown","blocked","dispatching"].includes(old.status))return {status:"unknown",final:null};
  try{
   const r=await sendWake({jobId,mode,choice},{
    armed:mode==="notify",testConfirmed:mode==="test"&&manualConfirmed,requestId:()=>crypto.randomUUID(),
    load:async()=>old,authorize:async()=>{lease=await obtain();return lease.token},
    save:async(id,state)=>{
     if(id!==jobId||state.jobId!==jobId)throw new SafeError("journal_id_mismatch");
     const sealed=await vault.seal(key,state),ticket={key,expected,sealed};
     if(state.status==="dispatching"){
      if(!lease||lease.expiresAt<=Date.now()||!beforeDispatch({...ticket,grantCipher:lease.grantCipher}))throw new AwaitFresh();
      crossed=true;expected=sealed;
     }else final=ticket;
    },
    call:async(token,req)=>{
      if(!crossed||called)throw new SafeError("missing_dispatch_gate","unknown");
      called=true;cached=null;return callProvider(token,req);
    }
   });
   return {status:!crossed&&mode==="approve"&&r.status==="needs_user"?"pre_dispatch_retryable":r.status,final};
  }catch(e){return {status:e instanceof AwaitFresh&&!crossed?"await_fresh":"unknown",final:null}}
 };
}
