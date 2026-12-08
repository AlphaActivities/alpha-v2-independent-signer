import test from 'node:test';
import assert from 'node:assert/strict';
import {assertSoloOwnerApprovalEvidence} from './solo-owner-approval.mjs';

// Synthetic equivalents of the actual GitHub run approvals API format.
// No signing key is needed or accessed in these tests.
function fixture(){
 const grant={version:3,grantId:'mike-overnight-0800',
  repository:'AlphaActivities/aksarbenlocksmiths',client:'mike',batchId:'0800',
  allowedPaths:['src/admin/main.tsx','src/admin/admin.css'],
  allowedModes:['scoped-ai-multi','approved-edits'],maxTasks:1,firstAssignmentId:8000,
  sourceRef:'preview/cloudflare',sourceCommit:'a'.repeat(40),
  issuedAt:'2026-12-07T20:00:00.000Z',expiresAt:'2026-12-09T20:00:00.000Z',
  window:{startsAt:'2026-12-08T04:00:00.000Z',endsAt:'2026-12-08T12:00:00.000Z'},
  rules:{additionalSpend:0,productionAllowed:false,noLiveCustomerDataWrites:true,
   stagingOnlyAfterTests:true,stopOnUnverifiedFailure:true,autonomousExecutionRequired:true}};
 const expectedRunId='47999900000',expectedCommit='b'.repeat(40);
 const run={id:Number(expectedRunId),name:'Protected overnight development authorization v3',
  event:'workflow_dispatch',head_branch:'main',head_sha:expectedCommit,
  repository:{full_name:'AlphaActivities/alpha-v2-independent-signer'},
  actor:{login:'AlphaActivities'},status:'in_progress',conclusion:null,run_attempt:1};
 const approvals=[{user:{login:'AlphaActivities'},state:'approved',
  environments:[{name:'alpha-v2-signing',can_admins_bypass:false}]}];
 return {grant,requestPath:'policies/overnight/0800.request.json',
  run,approvals,expectedRunId,expectedCommit};
}
test('sole owner approves an exact manually dispatched protected main signing run',()=>{
 const f=fixture();
 assert.deepEqual(assertSoloOwnerApprovalEvidence(f),{
  approved:true,owner:'AlphaActivities',grantId:'mike-overnight-0800',
  batchId:'0800',reviewedRunId:'47999900000',reviewedCommit:'b'.repeat(40),
  environment:'alpha-v2-signing',productionAllowed:false,additionalSpend:0
 });
});
test('missing review, changed review, different account or bypass always fail',()=>{
 for(const mutate of [
  f=>f.approvals=[],
  f=>f.approvals[0].state='pending',
  f=>f.approvals[0].state='rejected',
  f=>f.approvals[0].user.login='github-actions[bot]',
  f=>f.approvals[0].environments[0].name='production',
  f=>f.approvals[0].environments[0].can_admins_bypass=true,
  f=>f.approvals.push(structuredClone(f.approvals[0])),
  f=>f.run.actor.login='some-other-user',
  f=>f.run.run_attempt=2,
  f=>f.run.event='push',
  f=>f.run.head_branch='review/overnight-grant-v3-policy',
  f=>f.run.repository.full_name='AlphaActivities/untrusted',
  f=>f.run.name='Some other workflow',
  f=>f.run.status='completed',
  f=>f.run.conclusion='success',
  f=>f.run.id=3,
  f=>f.run.head_sha='c'.repeat(40),
  f=>f.expectedCommit='d'.repeat(40),
  f=>f.expectedRunId='100',
  f=>f.requestPath='policies/overnight/0801.request.json'
 ]){
  const f=fixture();mutate(f);
  assert.throws(()=>assertSoloOwnerApprovalEvidence(f),/not verified/);
 }
});
test('approval cannot expand staged client scope, spending, or files',()=>{
 for(const mutate of [
  f=>f.grant.rules.productionAllowed=true,
  f=>f.grant.rules.additionalSpend=1,
  f=>f.grant.allowedPaths.push('.env'),
  f=>f.grant.maxTasks=1001
 ]){
  const f=fixture();mutate(f);
  assert.throws(()=>assertSoloOwnerApprovalEvidence(f),
   /not verified|outside separately approved scope/);
 }
});
test('1,000 assignments still require the same exact protected owner approval',()=>{
 const f=fixture();
 f.grant.maxTasks=1000;
 assert.equal(assertSoloOwnerApprovalEvidence(f).approved,true);
 f.approvals[0].environments[0].can_admins_bypass=true;
 assert.throws(()=>assertSoloOwnerApprovalEvidence(f),/not verified/);
});
test('lack of trusted run identity is not an owner approval',()=>{
 for(const empty of [{},{run:{id:47999900000}},{approvals:[]}])
  assert.throws(()=>assertSoloOwnerApprovalEvidence(empty),/approved scope|not verified|reading/);
});
