/* Cipher-only, strongly consistent adapter. tx() must be DO transactionSync. */
const K=/^[A-Za-z0-9:_-]{1,180}$/;
const must=(x,code)=>{if(!x)throw Error(code)};
export class CipherStore{
 constructor(sql,tx,now=Date.now){this.sql=sql;this.tx=tx;this.now=now;sql.exec("CREATE TABLE IF NOT EXISTS sealed_records(k TEXT PRIMARY KEY,v TEXT,rev INTEGER NOT NULL,updated INTEGER NOT NULL)")}
 row(k){must(K.test(k),"bad_sealed_key");return this.sql.exec("SELECT v,rev FROM sealed_records WHERE k=?",k).toArray()[0]||null}
 getSync(k){return this.row(k)?.v??null}
 revSync(k){return this.row(k)?.rev??0}
 casSync(k,expected,next){
  const r=this.row(k);if((r?.v??null)!==expected)return false;
  if(next!==null){must(typeof next==="string"&&next.length<524288,"invalid_cipher");let p;try{p=JSON.parse(next)}catch{}must(p?.v===1&&typeof p.iv==="string"&&typeof p.ct==="string"&&Object.keys(p).length===3,"plaintext_storage_forbidden");}
  this.sql.exec("INSERT INTO sealed_records(k,v,rev,updated)VALUES(?,?,?,?) ON CONFLICT(k)DO UPDATE SET v=excluded.v,rev=excluded.rev,updated=excluded.updated",k,next,(r?.rev??0)+1,this.now());return true;
 }
 async get(k){return this.getSync(k)}
 async putIfAbsent(k,v){return this.tx(()=>this.casSync(k,null,v))}
 async compareDelete(k,e){return this.tx(()=>this.casSync(k,e,null))}
 async compareSwap(k,e,v){return this.tx(()=>this.casSync(k,e,v))}
}
