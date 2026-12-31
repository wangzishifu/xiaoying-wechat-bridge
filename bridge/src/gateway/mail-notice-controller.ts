import type {BridgePort} from './multi-contracts.ts';
import type {GatewayAuth} from '../shared/contracts.ts';
export interface MailNoticeHook {start(signal:AbortSignal):void; poke(signal:AbortSignal):void; reconcile(signal:AbortSignal):void; stop():Promise<void>}
type Outcome='accepted'|'unknown'|'needs_user'|'blocked'|'pre_dispatch_retryable';
type StoreOutcome='accepted'|'unknown'|'needs_user'|'pre_dispatch_retryable'|'pre_dispatch_blocked';
interface Store {recoverInterrupted(now:number):void;claim(meta:unknown,now:number):{id:string}|null;settle(id:string,outcome:StoreOutcome,now:number):string}
interface Dependencies {bridge:BridgePort;auth:()=>GatewayAuth;store:Store;sendWake:(args:{jobId:string},signal:AbortSignal)=>Promise<Outcome>;report?:(s:string)=>void;now?:()=>number;reconcileMs?:number}
export class MailNoticeController implements MailNoticeHook {
 private active=false;private dirty=false;private work?:Promise<void>;private last=-Infinity;private readonly now:()=>number;private readonly report:(s:string)=>void;private readonly interval:number;
 constructor(private readonly d:Dependencies){this.now=d.now??Date.now;this.report=d.report??(()=>{});this.interval=d.reconcileMs??30_000;if(!Number.isSafeInteger(this.interval)||this.interval<1000)throw Error('invalid reconciliation interval');}
 start(signal:AbortSignal){if(signal.aborted||this.active)return;this.d.store.recoverInterrupted(this.now());this.active=true;}
 poke(signal:AbortSignal){if(!this.active||signal.aborted)return;this.dirty=true;if(this.work)return;this.work=this.drain(signal).catch(()=>this.report('Mail wake staging unavailable.')).finally(()=>{this.work=undefined;if(this.dirty&&this.active&&!signal.aborted)this.poke(signal);});}
 reconcile(signal:AbortSignal){const now=this.now();if(now-this.last<this.interval)return;this.last=now;this.poke(signal);}
 private async drain(signal:AbortSignal){while(this.dirty&&this.active&&!signal.aborted){this.dirty=false;const meta=await this.d.bridge.post<unknown>('mail-wake-state',this.d.auth(),signal);if(!this.active||signal.aborted)return;const claim=this.d.store.claim(meta,this.now());if(!claim)continue;let result:StoreOutcome='unknown';if(signal.aborted||!this.active)result='pre_dispatch_retryable';else{let permitted=true;try{this.d.auth();}catch{permitted=false;}if(!permitted)result='pre_dispatch_retryable';else try {const s=await this.d.sendWake({jobId:claim.id},signal);result=s==='blocked'?'pre_dispatch_blocked':s==='accepted'||s==='unknown'||s==='needs_user'||s==='pre_dispatch_retryable'?s:'unknown';}catch{/* uncertain transport; no retry */}}this.d.store.settle(claim.id,result,this.now());}}
 async stop(){this.active=false;this.dirty=false;await this.work;}
}
