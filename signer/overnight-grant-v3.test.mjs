import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,verify} from 'node:crypto';
import {assertOvernightGrantV3,signOvernightGrantV3} from './overnight-grant-v3.mjs';
const sample=()=>({
 version:3,grantId:'mike-overnight-0800',
 repository:'AlphaActivities/aksarbenlocksmiths',client:'mike',batchId:'0800',
 allowedPaths:['src/admin/admin.css','src/admin/main.tsx'],
 allowedModes:['scoped-ai-multi','approved-edits'],
 maxTasks:1000,firstAssignmentId:8000,
 sourceRef:'preview/cloudflare',sourceCommit:'a'.repeat(40),
 issuedAt:'2026-12-07T20:00:00.000Z',
 expiresAt:'2026-12-09T20:00:00.000Z',
 window:{startsAt:'2026-12-08T04:00:00.000Z',endsAt:'2026-12-08T12:00:00.000Z'},
 rules:{additionalSpend:0,productionAllowed:false,noLiveCustomerDataWrites:true,
  stagingOnlyAfterTests:true,stopOnUnverifiedFailure:true,
  autonomousExecutionRequired:true}
});
test('bounded 1,000 task draft grant may be validated but is not signed by this test',()=>{
 assert.equal(assertOvernightGrantV3(sample()),true);
});
test('ephemeral Ed25519 test signature binds every approval constraint',()=>{
 const {privateKey,publicKey}=generateKeyPairSync('ed25519');
 const grant=sample(),signed=signOvernightGrantV3(grant,privateKey);
 assert(verify(null,Buffer.from(JSON.stringify(['alpha-v2-overnight',3,signed.grant])),
  publicKey,Buffer.from(signed.signature,'base64')));
 const altered=structuredClone(grant);altered.maxTasks=1001;
 assert(!verify(null,Buffer.from(JSON.stringify(['alpha-v2-overnight',3,altered])),
  publicKey,Buffer.from(signed.signature,'base64')));
});
test('no v2 standing grant or historical Batch002 can authorize an overnight',()=>{
 const grant=sample();grant.version=2;
 assert.throws(()=>assertOvernightGrantV3(grant),/separately approved/);
 const old=sample();old.batchId='002';old.grantId='mike-overnight-002';
 assert.throws(()=>assertOvernightGrantV3(old),/separately approved/);
});
for(const [label,mutation] of Object.entries({
 production:g=>g.rules.productionAllowed=true,
 spending:g=>g.rules.additionalSpend=1,
 customerWrites:g=>g.rules.noLiveCustomerDataWrites=false,
 skipAcceptance:g=>g.rules.stagingOnlyAfterTests=false,
 skipFailureGate:g=>g.rules.stopOnUnverifiedFailure=false,
 notAutonomous:g=>g.rules.autonomousExecutionRequired=false,
 moreTasks:g=>g.maxTasks=1001,
 tooManyAssignmentIds:g=>g.firstAssignmentId=7999,
 unsafeFile:g=>g.allowedPaths.push('.env'),
 duplicateFile:g=>g.allowedPaths.push(g.allowedPaths[0]),
 unauditedRepo:g=>g.repository='AlphaActivities/unverified',
 unauditedClient:g=>g.client='juan',
 alternateMode:g=>g.allowedModes.push('shell'),
 untrustedBranch:g=>g.sourceRef='main',
 missingCommit:g=>g.sourceCommit='head',
 expiredWindow:g=>g.window.endsAt='2026-12-11T12:00:00.000Z',
 excessiveWindow:g=>g.window.endsAt='2026-12-09T02:00:00.000Z',
 endlessGrant:g=>g.expiresAt='2027-12-09T20:00:00.000Z',
 extraPermission:g=>g.allowAllProduction=true
}))test('reject overnight signer expansion: '+label,()=>{
 const grant=sample();mutation(grant);
 assert.throws(()=>assertOvernightGrantV3(grant),/separately approved/);
});
