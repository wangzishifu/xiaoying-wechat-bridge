import {readFile,mkdir,cp,writeFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
export function validate(c){
 if(!c||Object.keys(c).sort().join()!=='audience,origin,owner,recipient,siteId')throw Error('invalid fields');
 const u=new URL(c.origin);
 if(u.origin!==c.origin||u.protocol!=='https:'||u.username||u.password||u.port||u.hostname.split('.').length<3||/(^|\.)(test|invalid|local|localhost)$/.test(u.hostname)||/^[0-9.]+$/.test(u.hostname))throw Error('invalid origin');
 if(!/^[A-Za-z0-9._+%-]+@gmail\.com$/.test(c.owner)||!/^[a-z0-9](?:[a-z0-9.-]{0,60}[a-z0-9])?@dotmail\.com$/.test(c.recipient))throw Error('invalid address');
 if(!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(c.siteId)||!/^[a-zA-Z0-9._:-]{1,128}$/.test(c.audience))throw Error('invalid identity');
 return Object.fromEntries(['origin','owner','recipient','siteId','audience'].map(k=>[k,c[k]]));
}
if(process.argv[1]===fileURLToPath(import.meta.url)){
 try{const c=validate(JSON.parse(await readFile(new URL('./config.local.json',import.meta.url),'utf8')));
 const dist=new URL('./dist/',import.meta.url);await mkdir(dist,{recursive:true});
 await cp(new URL('./src/',import.meta.url),dist,{recursive:true});
 await writeFile(new URL('instance.mjs',dist),Object.entries(c).map(([k,v])=>'export const '+k+' = '+JSON.stringify(v)+';').join('\n')+'\n',{mode:0o600});
 console.log('已生成 notifier/dist。此目录含实例标识和邮箱，不要提交。');
 }catch(e){console.error('未生成。请检查 notifier/config.local.json（不会打印设置）。');process.exitCode=1;}
}
