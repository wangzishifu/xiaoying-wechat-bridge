"""Offline screening for accidental private files. Human review is still necessary."""
from pathlib import PurePosixPath
import re, stat, sys, zipfile
DENY_DIRS={'.git','.runtime','.wrangler','node_modules','dist','.cache'}
DENY_EXT={'.exe','.obj','.dll','.sqlite','.log','.pem','.key','.zip','.tar','.gz'}
PATTERNS={
 'private key':r'-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----',
 'token':r'(?:ya29\.[A-Za-z0-9._-]{12,}|GOCSPX-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{24,})',
 'address':r'(?<![\w.-])[\w.+%-]+@(?:gmail|dotmail)\.com\b',
 'bound host':r'[\w-]+(?:\.[\w-]+)*\.(?:workers\.dev|chatgpt\.site|oaiusercontent\.com)\b',
 'personal identifier':r'(?:appgprj_|libfile_|BotmailInbox_|BotmailMessage_)[a-zA-Z0-9]{12,}',
 'local path':r'(?:[a-zA-Z]:[\\/]+Users[\\/]+[^\s\\/]+|/[U]sers/[^\s/]+/|/workspace[/]scratch/)',
}
def audit(z):
 errors=[]; names=set()
 for i in z.infolist():
  p=PurePosixPath(i.filename)
  if i.filename in names or p.is_absolute() or '..' in p.parts or chr(92) in i.filename or stat.S_ISLNK(i.external_attr>>16):
   errors.append((str(p),'invalid path'));continue
  names.add(i.filename)
  if i.is_dir():continue
  if DENY_DIRS.intersection(p.parts) or p.suffix.lower() in DENY_EXT or p.name in ('.env','config.local.json','private-settings.json') or p.name.startswith('.env.') and p.name!='.env.example':
   errors.append((str(p),'non-source file'));continue
  s=z.read(i).decode('utf8')
  for label,pat in PATTERNS.items():
   if re.search(pat,s,re.I):errors.append((str(p),label))
  if p.name=='hosting.json' and 'project_id' in s:errors.append((str(p),'bound project'))
 return errors
if __name__=='__main__':
 with zipfile.ZipFile(sys.argv[1]) as z:
  if z.testzip():raise SystemExit('CRC failed')
  issues=audit(z)
  for row in issues:print(*row,sep=': ')
  if issues:raise SystemExit(1)
  print('ZIP integrity and privacy-pattern checks passed:',len(z.namelist()),'entries.')
