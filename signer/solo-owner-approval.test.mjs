import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {assertSoloOwnerApprovalEvidence,assertProtectedSoloOwnerApproval} from './solo-owner-approval.mjs';

const owner='AlphaActivities';
function fixture(){
 const grant={version:3,grantId:'mike-overnight-0800',repository:'AlphaActivities/aksarbenlocksmiths',
  client:'mike',batchId:'0800',allowedPaths:['src/admin/main.tsx','src/admin/admin.css'],
  allowedModes:['scoped-ai-multi','approved-edits'],maxTasks:1,firstAssignmentId:8000,
  sourceRef:'preview/cloudflare',sourceCommit:'a'.repeat(40),
  issuedAt:'2026-12-07T20:00:00.000Z',expiresAt:'2026-12-09T20:00:00.000Z',
  window:{startsAt:'2026-12-08T04:00:00.000Z',endsAt:'2026-12-08T12:00:00.000Z'},
  rules:{additionalSpend:0,productionAllowed:false,noLiveCustomerDataWrites:true,
   stagingOnlyAfterTests:true,stopOnUnverifiedFailure:true,autonomousExecutionRequired:true}};
 const approval={version:1,kind:'solo-owner-protected-environment',
  grantId:grant.grantId,batchId:grant.batchId,requestDigest:createHash('sha256').update(JSON.stringify(grant)).digest('hex'),
  requestCommit:'b'.repeat(40),approvedBy:owner,approvalRunId:'47999900000',
  environment:'alpha-v2-signing',environmentApproved:true,
  productionAllowed:false,additionalSpend:0,approvedAt:'2026-12-07T21:00:00.000Z'};
 const evidence={source:'github-actions-api',runId:approval.approvalRunId,
  actorLogin:'github-actions[bot]',headSha:approval.requestCommit,
  workflowName:'Protected overnight development authorization v3',
  environmentName:'alpha-v2-signing',environmentReviewStatus:'approved',
  environmentReviewer:owner,conclusion:'success',ref:'refs/heads/main'};
 return {grant,approval,evidence,expectedOwnerLogin:owner};
}
test('simulated protected owner review matches exact request and trusted GitHub run identity',()=>{
 const args=fixture();
 assert.deepEqual(assertSoloOwnerApprovalEvidence(args),{
  verified:true,grantId:'mike-overnight-0800',batchId:'0800',
  approvalRunId:'47999900000',owner,productionAllowed:false,additionalSpend:0
 });
 assert(!('signature' in assertSoloOwnerApprovalEvidence(args)));
});
test('rejects missing independent environment evidence, owner ambiguity and altered requests',()=>{
 for(const change of [
  a=>{a.evidence=null},
  a=>{a.expectedOwnerLogin=undefined},
  a=>{a.approval.approvedBy='AlphaV2'},
  a=>{a.evidence.environmentReviewer='AlphaV2'},
  a=>{a.evidence.environmentReviewStatus='pending'},
  a=>{a.evidence.environmentName='unprotected'},
  a=>{a.evidence.headSha='c'.repeat(40)},
  a=>{a.evidence.ref='refs/heads/review'},
  a=>{a.evidence.conclusion='failure'},
  a=>{a.evidence.runId='4'},
  a=>{a.evidence.source='browser-payload'},
  a=>{a.approval.requestDigest='0'.repeat(64)},
  a=>{a.approval.approvedAt='2027-12-07T21:00:00.000Z'},
  a=>{a.approval.productionAllowed=true},
  a=>{a.approval.additionalSpend=1},
  a=>{a.grant.allowedPaths.push('.env')},
  a=>{a.approval.unreviewedOverride=true}
 ]){
  const args=fixture();change(args);
  assert.throws(()=>assertSoloOwnerApprovalEvidence(args),/approved scope|independently verified/);
 }
});
test('an ephemeral test key cannot impersonate the existing pinned protected Ed25519 signer',()=>{
 const args=fixture();
 const {publicKey}=generateKeyPairSync('ed25519');
 assert.throws(()=>assertProtectedSoloOwnerApproval({...args,publicKey}),
  /independently verified/);
 assert.throws(()=>assertProtectedSoloOwnerApproval(args),/independently verified/);
});
test('an executor-supplied owner login cannot substitute for the exact configured account',()=>{
 const args=fixture();
 args.expectedOwnerLogin='untrusted-executor';
 assert.throws(()=>assertSoloOwnerApprovalEvidence(args),/independently verified/);
});
