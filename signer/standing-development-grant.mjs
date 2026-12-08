import {createPrivateKey,sign} from 'node:crypto';
const EXPECTED={version:2,grantId:'mike-private-visual-v2',repository:'AlphaActivities/aksarbenlocksmiths',client:'mike',batchId:'002',allowedPaths:['src/admin/main.tsx','src/admin/admin.css'],allowedModes:['scoped-ai-multi','approved-edits'],maxTasks:300,issuedAt:'2026-12-07T00:00:00.000Z',expiresAt:'2027-12-07T00:00:00.000Z',rules:{additionalSpend:0,productionAllowed:false,noLiveCustomerDataWrites:true,stagingOnlyAfterTests:true,stopOnUnverifiedFailure:true,autonomousExecutionRequired:true}};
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
