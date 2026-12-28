import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
export const sha = bytes => createHash('sha256').update(bytes).digest('hex');
export const names = ['sdk','cloudflare','node','aws-lambda','mcp'].map(n=>'@licenchain/'+n)
  .concat(['licenchain-sdk','licenchain-aws-lambda','licenchain-mcp']);
export function coordinates(name,v) {
  assert(names.includes(name) && /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(v));
  return name.startsWith('@') ?
    {file:'npm/'+name.slice(1).replace('/','-')+'-'+v+'.tgz',link:'https://www.npmjs.com/package/'+name+'/v/'+v} :
    {file:'python/'+name.replaceAll('-','_')+'-'+v+'-py3-none-any.whl',link:'https://pypi.org/project/'+name+'/'+v+'/'};
}
async function get(url) {
  const res=await fetch(url,{redirect:'error',signal:AbortSignal.timeout(30000)});
  assert.equal(res.status,200,'registry readback failed');
  return res;
}
export async function registry(name,v) {
  const {file}=coordinates(name,v);
  const npm=name.startsWith('@');
  const meta=await (await get(npm?'https://registry.npmjs.org/'+encodeURIComponent(name)+'/'+v:
    'https://pypi.org/pypi/'+name+'/'+v+'/json')).json();
  const url=new URL(npm?meta.dist.tarball:meta.urls.find(x=>x.filename===file.split('/')[1]&&!x.yanked).url);
  assert.equal(url.origin,npm?'https://registry.npmjs.org':'https://files.pythonhosted.org');
  assert(!url.username&&!url.password);
  const bytes=await (await get(url)).arrayBuffer();
  assert(bytes.byteLength>0);
  return sha(Buffer.from(bytes));
}
export async function verify(m,lookup=registry) {
  assert.match(m.commit,/^[0-9a-f]{40}$/);
  assert.match(m.contract,/^[0-9a-f]{64}$/);
  assert.match(m.run,/^[1-9]\d*$/);
  assert.deepEqual(Object.keys(m.packages).sort(),[...names].sort());
  for (const name of names) {
    const {link}=coordinates(name,m.version);
    assert.match(m.packages[name].sha256,/^[a-f0-9]{64}$/);
    assert.deepEqual(m.packages[name],{link,sha256:await lookup(name,m.version)});
  }
}
