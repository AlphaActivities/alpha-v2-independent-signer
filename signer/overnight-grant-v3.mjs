import {createPrivateKey,sign} from 'node:crypto';

// Draft-only policy validator. The protected signing workflow is NOT wired.
// Existing standing v2 grant, key and environment are untouched.
const ALLOWED=Object.freeze({
 mike:{repository:'AlphaActivities/aksarbenlocksmiths',
  paths:['src/admin/admin.css','src/admin/main.tsx']}
});
const SHA40=/^[0-9a-f]{40}$/;
const ISO=/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;
const keys=(x,expected)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 Object.keys(x).sort().join('|')===expected.slice().sort().join('|');
const fail=()=>{throw Error('Overnight signing request outside separately approved scope')};
export function assertOvernightGrantV3(grant){
 if(!keys(grant,['version','grantId','repository','client','batchId',
  'allowedPaths','allowedModes','maxTasks','firstAssignmentId',
  'sourceRef','sourceCommit','issuedAt','expiresAt','window','rules']))fail();
 const c=ALLOWED[grant.client];
 if(grant.version!==3||!c||grant.repository!==c.repository||
  !/^0[89]\d{2}$/.test(grant.batchId??'')||
  grant.grantId!==grant.client+'-overnight-'+grant.batchId||
  grant.sourceRef!=='preview/cloudflare'||!SHA40.test(grant.sourceCommit??'')||
  !Number.isInteger(grant.maxTasks)||grant.maxTasks<1||grant.maxTasks>1000||
  !Number.isSafeInteger(grant.firstAssignmentId)||grant.firstAssignmentId<8000||
  grant.firstAssignmentId+grant.maxTasks-1>999999999999)fail();
 if(!Array.isArray(grant.allowedPaths)||grant.allowedPaths.length<1||
  grant.allowedPaths.length>c.paths.length||
  new Set(grant.allowedPaths).size!==grant.allowedPaths.length||
  grant.allowedPaths.some(p=>!c.paths.includes(p)))fail();
 if(!Array.isArray(grant.allowedModes)||grant.allowedModes.length<1||
  new Set(grant.allowedModes).size!==grant.allowedModes.length||
  grant.allowedModes.some(m=>!['scoped-ai-multi','approved-edits'].includes(m)))fail();
 if(!keys(grant.rules,['additionalSpend','productionAllowed',
  'noLiveCustomerDataWrites','stagingOnlyAfterTests',
  'stopOnUnverifiedFailure','autonomousExecutionRequired'])||
  grant.rules.additionalSpend!==0||grant.rules.productionAllowed!==false||
  grant.rules.noLiveCustomerDataWrites!==true||
  grant.rules.stagingOnlyAfterTests!==true||
  grant.rules.stopOnUnverifiedFailure!==true||
  grant.rules.autonomousExecutionRequired!==true)fail();
 if(!keys(grant.window,['startsAt','endsAt']))fail();
 const timestamps=[grant.issuedAt,grant.expiresAt,
  grant.window.startsAt,grant.window.endsAt];
 if(timestamps.some(s=>typeof s!=='string'||!ISO.test(s)||
  !Number.isFinite(Date.parse(s))||new Date(s).toISOString()!==s))fail();
 const [issued,expires,start,end]=timestamps.map(Date.parse);
 if(expires<=issued||expires-issued>72*3600000||
  start<issued||end>expires||end<=start||end-start>16*3600000)fail();
 return true;
}
export function signOvernightGrantV3(grant,key){
 assertOvernightGrantV3(grant);
 const k=key?.type==='private'?key:createPrivateKey(key);
 if(k.asymmetricKeyType!=='ed25519')fail();
 return {grant,signature:sign(null,
  Buffer.from(JSON.stringify(['alpha-v2-overnight',3,grant])),k).toString('base64')};
}
