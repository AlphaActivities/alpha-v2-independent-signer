import {createPrivateKey,sign} from 'node:crypto';
import {readFileSync} from 'node:fs';

const EXPECTED=JSON.parse(readFileSync(new URL('../policies/mike-private-visual-v2.request.json',import.meta.url),'utf8'));
function canonical(o){
 if(Array.isArray(o))return o.map(canonical);
 if(o&&typeof o==='object')return Object.fromEntries(Object.keys(o).sort().map(k=>[k,canonical(o[k])]));
 return o;
}
export function assertDevelopmentGrantRequest(grant){
 if(!grant||JSON.stringify(canonical(grant))!==JSON.stringify(canonical(EXPECTED)))
  throw Error('Standing development request outside owner approved bounds');
 if(grant.version!==2||grant.grantId!=='mike-private-visual-v2'||grant.client!=='mike'||
  grant.batchId!=='002'||grant.maxTasks!==300||grant.rules.productionAllowed!==false||
  grant.rules.additionalSpend!==0)
  throw Error('Standing development authority rejected');
 return true;
}
export function signDevelopmentGrant(grant,key){
 assertDevelopmentGrantRequest(grant);
 const privateKey=key?.type==='private'?key:createPrivateKey(key);
 if(privateKey.asymmetricKeyType!=='ed25519')throw Error('Protected Ed25519 signer required');
 return {grant,signature:sign(null,Buffer.from(JSON.stringify(['alpha-v2-standing-development',2,grant])),privateKey).toString('base64')};
}
