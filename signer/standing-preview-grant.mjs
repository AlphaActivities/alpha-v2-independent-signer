import {createPrivateKey,sign} from 'node:crypto';

// This file runs only in the independent signing repository.
// It grants a bounded capability, not an unrestricted ability to self-sign work.
const expectedPaths=['src/admin/Entrance.tsx','src/admin/admin.css'];
const rules={additionalSpend:0,productionAllowed:false,stagingOnlyAfterTests:true,stopOnUnverifiedFailure:true,noLiveCustomerDataWrites:true,autonomousExecutionRequired:true};
function same(a,b){return JSON.stringify(a)===JSON.stringify(b);}
export function assertGrantRequest(grant){
 if(!grant||grant.version!==1||grant.grantId!=='mike-private-preview-v1'||grant.repository!=='AlphaActivities/aksarbenlocksmiths'||grant.client!=='mike'||grant.maxTasks!==2||grant.issuedAt!=='2026-12-06T00:00:00.000Z'||grant.expiresAt!=='2027-12-06T00:00:00.000Z')throw Error('Standing grant identity rejected');
 if(!same(Object.keys(grant).sort(),['allowedModes','allowedPaths','client','expiresAt','grantId','issuedAt','maxTasks','repository','rules','version'].sort())||!same(grant.allowedPaths,expectedPaths)||!same(grant.allowedModes,['scoped-ai-multi','approved-edits'])||!same(Object.keys(grant.rules??{}).sort(),Object.keys(rules).sort()))throw Error('Standing grant file scope rejected');
 for(const [key,value] of Object.entries(rules))if(grant.rules[key]!==value)throw Error('Standing grant protection rejected');
 return true;
}
export function signStandingGrant(grant,privateKey){
 assertGrantRequest(grant);
 const key=privateKey?.type==='private'?privateKey:createPrivateKey(privateKey);
 if(key.asymmetricKeyType!=='ed25519')throw Error('Ed25519 key required');
 const payload=JSON.stringify(['alpha-v2-standing-preview',1,grant]);
 return {grant,signature:sign(null,Buffer.from(payload,'utf8'),key).toString('base64')};
}
