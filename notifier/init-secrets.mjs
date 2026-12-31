import {randomBytes} from 'node:crypto';
import {mkdir,writeFile} from 'node:fs/promises';
import {passwordRecord} from './src/password-boundary.mjs';
const b=(n=32)=>randomBytes(n).toString('base64url');
const dataKey=randomBytes(32).toString('base64'), password=b(), salt=b(16);
const seed={BRIDGE_TOKEN:b(),DATA_KEY_B64:dataKey,VAULT_KEY:b(),GATEWAY_WAKE_HMAC_KEY:b(),OWNER_PASSWORD_RECORD:await passwordRecord(password,salt),ADMIN_LOGIN_PASSWORD:password};
const dst=new URL('../.runtime/',import.meta.url);
await mkdir(dst,{mode:0o700,recursive:true});
try{await writeFile(new URL('private-settings.json',dst),JSON.stringify(seed,null,2)+'\n',{mode:0o600,flag:'wx'});console.log('已生成 .runtime/private-settings.json，不覆盖旧文件。不要发送或上传。');}
catch(e){console.error(e.code==='EEXIST'?'文件已存在；为防止意外换钥，未覆盖。':'写入失败。');process.exitCode=1;}
