import { readFileSync as read } from 'node:fs';
import { names, coordinates, sha, verify } from './registry-receipt.mjs';
const {RELEASE_VERSION:version,GITHUB_SHA:commit,GITHUB_RUN_ID:run}=process.env;
const contract=JSON.parse(read('contract/PROVENANCE.json')).pin.publicContractSha256;
const packages={};
for (const name of names) {
  const {link,file}=coordinates(name,version);
  packages[name]={link,sha256:sha(read('artifact/'+file))};
}
const receipt={version,commit,run,contract,packages};
await verify(receipt);
console.log(JSON.stringify(receipt));
