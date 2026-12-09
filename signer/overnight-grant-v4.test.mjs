import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync,verify} from 'node:crypto';
import {assertOvernightGrantV4,signOvernightGrantV4,v4RequestPath} from './overnight-grant-v4.mjs';
import {assertSoloOwnerApprovalEvidenceV4} from './solo-owner-approval-v4.mjs';

const original=JSON.parse(readFileSync(new URL('../policies/overnight/0800.reissue-1.request.json',import.meta.url),'utf8'));
const sample=()=>structuredClone(original);
test('v4 request pins exact 8018 assignment, immutable prior grant, source and synthetic visual mode',()=>{
 assert.equal(assertOvernightGrantV4(sample()),true);
 assert.equal(sample().sourceCommit,'94ec26a7f0536afd42c9a94df73162225de783b5');
 assert.equal(sample().verification.sourceWorkerVersion,'85c2897e-33e2-40ca-900c-b820b4cdaa9c');
 assert.equal(sample().maxTasks,1);
});
test('v4 Ed25519 is domain-separated from v3 and binds all consent',()=>{
 const {privateKey,publicKey}=generateKeyPairSync('ed25519');
 const signed=signOvernightGrantV4(sample(),privateKey);
 const data=g=>Buffer.from(JSON.stringify(['alpha-v2-overnight',4,g]));
 assert(verify(null,data(signed.grant),publicKey,Buffer.from(signed.signature,'base64')));
 assert(!verify(null,Buffer.from(JSON.stringify(['alpha-v2-overnight',3,signed.grant])),
  publicKey,Buffer.from(signed.signature,'base64')));
 const forged=sample();forged.verification.dataMode='live-customer';
 assert(!verify(null,data(forged),publicKey,Buffer.from(signed.signature,'base64')));
});
for(const [label,change] of Object.entries({
 production:g=>g.rules.productionAllowed=true,
 spending:g=>g.rules.additionalSpend=1,
 customerWrite:g=>g.rules.noLiveCustomerDataWrites=false,
 noAutonomy:g=>g.rules.autonomousExecutionRequired=false,
 extraTask:g=>g.maxTasks=2,
 otherAssignment:g=>g.firstAssignmentId=8019,
 wrongCommit:g=>g.sourceCommit='a'.repeat(40),
 wrongManifest:g=>g.manifestDigest='0'.repeat(64),
 wrongVersion:g=>g.verification.sourceWorkerVersion='a'.repeat(8)+'-aaaa-aaaa-aaaa-'+'a'.repeat(12),
 liveCustomer:g=>g.verification.dataMode='live-customer',
 ownerCookie:g=>g.verification.method='owner-session-cookie',
 extraPath:g=>g.allowedPaths.push('.env'),
 alternateMode:g=>g.allowedModes.push('scoped-ai-multi'),
 overwriteOriginal:g=>g.grantId='mike-overnight-0800',
 mismatchedPrior:g=>g.reapprovalOf='another',
 publicRoute:g=>g.verification.target='aksarbenlocksmiths',
 longWindow:g=>g.window.endsAt='2026-12-10T10:00:00.000Z',
 extraField:g=>g.verification.ownerEmail='example@example.invalid'
}))test('v4 denies scope expansion: '+label,()=>{
 const g=sample();change(g);
 assert.throws(()=>assertOvernightGrantV4(g),/protected scope/);
});
const goodEvidence=()=>({grant:sample(),requestPath:v4RequestPath,
 expectedRunId:'123456',expectedCommit:'a'.repeat(40),
 run:{id:123456,name:'Protected overnight development reauthorization v4',
 event:'workflow_dispatch',head_branch:'main',head_sha:'a'.repeat(40),
 repository:{full_name:'AlphaActivities/alpha-v2-independent-signer'},
 actor:{login:'AlphaActivities'},status:'in_progress',conclusion:null,run_attempt:1},
 approvals:[{state:'approved',user:{login:'AlphaActivities'},
 environments:[{name:'alpha-v2-signing',can_admins_bypass:false}]}]});
test('only exact protected owner environment approval may release v4 signing',()=>{
 assert.equal(assertSoloOwnerApprovalEvidenceV4(goodEvidence()).approved,true);
 for(const mutate of [
  x=>x.run.actor.login='someone-else',
  x=>x.run.run_attempt=2,
  x=>x.run.head_branch='review',
  x=>x.approvals[0].user.login='bot',
  x=>x.approvals[0].environments[0].can_admins_bypass=true,
  x=>x.approvals.push(x.approvals[0]),
  x=>x.requestPath='policies/overnight/0800.request.json'
 ]){const x=goodEvidence();mutate(x);
  assert.throws(()=>assertSoloOwnerApprovalEvidenceV4(x),/not verified/);}
});
