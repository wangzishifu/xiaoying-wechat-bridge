export class NoticeStore {
 constructor(path:string,config:{site:string;cap?:number;cooldownMs?:number});
 recoverInterrupted(now:number):void;
 claim(meta:unknown,now:number):{id:string}|null;
 settle(id:string,outcome:'accepted'|'unknown'|'needs_user'|'pre_dispatch_retryable'|'pre_dispatch_blocked',now:number):string;
 rows():Array<{id:string;state:string}>;
 close():void;
}
