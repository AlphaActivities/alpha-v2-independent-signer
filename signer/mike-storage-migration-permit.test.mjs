import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {makeDecision,approvalComment,verifyMigrationHistory,verifyPrerequisites,signMigrationPermit,verifyMigrationPermit} from './mike-storage-migration-permit.mjs';
import {approvalComment as oldComment,parseDecision} from './mike-owner-policy-v2.mjs';
const repo='AlphaActivities/alpha-v2-independent-signer', head='a'.repeat(40), id=99999;
const input={decision:'APPROVE EXACT MIKE 8019 STORAGE MIGRATION'};
const d=makeDecision(input,id,head);
const policy=JSON.parse(readFileSync(new URL('../policies/mike-owner-policy-v2.signed.json',import.meta.url)));
const old=JSON.parse(Buffer.from(policy.manifest,'base64'));
const original=parseDecision({reviewed_commit:d.reviewedCommit,migration_digest:d.migrationDigest,fresh_baseline:'APPROVE STANDING FRESH BASELINE 8019',checks_json:JSON.stringify(old.checks)},old.protectedApprovalRunId);
const now=old.issuedAt+1000;
const none={version:1,revokedIds:[]};
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const pem=privateKey.export({format:'pem',type:'pkcs8'});
const fp=createHash('sha256').update(publicKey.export({format:'der',type:'spki'})).digest('hex');
const opts={now,expectedFingerprint:fp};
const sign=()=>signMigrationPermit(d,pem,opts);
const approved=()=>({state:'approved',user:{id:d.ownerId},comment:approvalComment(d),environments:[{name:'alpha-v2-signing'}]});
const names=new Map([[450373096,['compile']],[443701406,['verify']],[456844118,['recovery-contract','capacity-ledger']],[456932057,['integrated']],[456850208,['review']],[456878365,['concurrency']],[459800496,['integrated-launch-contract','direct-postgresql-resume']],[456974232,['ledger']]]);
const fixture=()=>{
 let calls=[];const api=async p=>{
  calls.push(p);
  if(p.endsWith('/git/ref/heads/main'))return {ref:'refs/heads/main',object:{type:'commit',sha:head}};
  if(p.includes('/contents/')){
   const [path,ref]=p.split('/contents/')[1].split('?ref=');
   const sig=p.startsWith('repos/'+repo+'/');
   assert.equal(ref,sig?head:d.reviewedCommit);
   const content=sig?Buffer.from(JSON.stringify(path.endsWith('revocations.json')?none:policy)):readFileSync(new URL('./fixtures/mike-8019/'+path.split('/').at(-1),import.meta.url));
   return {path,type:'file',encoding:'base64',content:content.toString('base64')};
  }
  const run=Number(p.match(/runs\/(\d+)/)?.[1]);
  const signing=run===old.protectedApprovalRunId,c=old.checks.find(c=>c.runId===run);
  if(p.endsWith('/approvals'))return [{state:'approved',user:{id:d.ownerId},comment:oldComment(original),environments:[{name:'alpha-v2-signing'}]}];
  if(p.includes('/jobs?')){
   const n=signing?['preflight','sign','prepare-publication']:names.get(c.workflowId);
   return {total_count:n.length,jobs:n.map(name=>({name,run_id:run,status:'completed',conclusion:'success'}))};
  }
  return {id:run,repository:{full_name:signing?repo:d.repository},workflow_id:signing?464110953:c.workflowId,head_sha:d.reviewedCommit,head_branch:'main',event:signing?'workflow_dispatch':c.event,status:'completed',conclusion:'success',run_attempt:1,actor:{id:d.ownerId},triggering_actor:{id:d.ownerId}};
 };return {api,calls};
};
test('exact scope and digest, no production, capacity, execution or spend',()=>{
 assert.equal(d.projectRef,'zkmpjxqalntloinlaxmh');assert.equal(d.files.length,2);assert.equal(d.executionAuthorized,false);assert.equal(d.capacityMigrationAuthorized,false);assert.equal(d.productionAllowed,false);assert.equal(d.additionalSpendCents,0);
});
for(const bad of [{decision:'DENY'},{...input,projectRef:'other'},{...input,assignmentId:'8020'},{...input,executionAuthorized:true}])test('reject alternate input '+JSON.stringify(bad),()=>assert.throws(()=>makeDecision(bad,id,head)));
test('reject invalid run and commit',()=>{assert.throws(()=>makeDecision(input,0,head));assert.throws(()=>makeDecision(input,id,'main'));});
test('comment bound to exact source, run and canonical scope',()=>{assert.notEqual(approvalComment(d),approvalComment(makeDecision(input,id+1,head)));assert.notEqual(approvalComment(d),approvalComment(makeDecision(input,id,'b'.repeat(40))));assert.throws(()=>approvalComment({...d,projectRef:'other'}));});
test('accept exact protected approval, reject malformed, wrong owner/environment/decision or duplicates',()=>{
 verifyMigrationHistory([approved()],d);
 for(const h of [[],[approved(),approved()],[{...approved(),state:'rejected'}],[{...approved(),comment:oldComment(original)}],[{...approved(),user:{id:1}}],[{...approved(),environments:[{name:'other'}]}]])assert.throws(()=>verifyMigrationHistory(h,d));
});
test('exact published policy, protected signing run and nine machine checks, all read only',async()=>{
 const f=fixture();assert.deepEqual(await verifyPrerequisites(d,f.api,{now}),none);assert.equal(f.calls.filter(x=>x.endsWith('/git/ref/heads/main')).length,2);assert.equal(f.calls.filter(x=>x.includes('/contents/')&&x.includes(d.repository)).length,2);
});
test('reject stale or changed signer head, revoked standing, tampered SQL, failed original run, missing job',async()=>{
 for(const mutation of [
  (p,r)=>p.endsWith('/git/ref/heads/main')?{...r,object:{type:'commit',sha:'b'.repeat(40)}}:r,
  (p,r)=>p.includes('revocations.json')?{...r,content:Buffer.from(JSON.stringify({version:1,revokedIds:[d.standingApprovalId]})).toString('base64')}:r,
  (p,r)=>p.includes('storage.review.sql')?{...r,content:'YQ=='}:r,
  (p,r)=>p.endsWith('/actions/runs/'+d.standingApprovalRunId)?{...r,conclusion:'failure'}:r,
  (p,r)=>p.includes('/jobs?')?{...r,total_count:0,jobs:[]}:r,
  (p,r)=>p.endsWith('/approvals')?[]:r
 ]){const f=fixture();await assert.rejects(()=>verifyPrerequisites(d,async p=>mutation(p,await f.api(p)),{now}));}
});
test('reject signer head drift during exact reread',async()=>{const f=fixture();let n=0;await assert.rejects(()=>verifyPrerequisites(d,async p=>p.endsWith('/git/ref/heads/main')&&++n===2?{ref:'refs/heads/main',object:{type:'commit',sha:'b'.repeat(40)}}:f.api(p),{now}),/drift/);});
test('sign only single application and never assignment grant, separate freshness from standing policy',()=>{
 const a=sign();const p=verifyMigrationPermit(d,a,none,opts);assert.equal(p.migrationAuthorized,true);assert.equal(p.singleApplication,true);assert.equal(p.executionAuthorized,false);assert.equal(p.expiresAt-now,86400000);assert.equal(old.validUntilRevoked,true);assert.equal(Object.hasOwn(old,'expiresAt'),false);
});
test('reject wrong key, altered signature, extra fields, wrong run, expired/future permit',()=>{
 const a=sign();assert.throws(()=>signMigrationPermit(d,pem,{now}));assert.throws(()=>verifyMigrationPermit(d,{...a,signature:Buffer.alloc(64).toString('base64')},none,opts));assert.throws(()=>verifyMigrationPermit(d,{...a,extra:true},none,opts));assert.throws(()=>verifyMigrationPermit(makeDecision(input,id+1,head),a,none,opts));assert.throws(()=>verifyMigrationPermit(d,a,none,{...opts,now:now-1}));assert.throws(()=>verifyMigrationPermit(d,a,none,{...opts,now:now+86400000}));
});
test('reject permit revocation, standing revocation and unavailable/bad ledger',()=>{
 const a=sign(),p=verifyMigrationPermit(d,a,none,opts);
 for(const revoked of [{version:1,revokedIds:[p.permitId]},{version:1,revokedIds:[d.standingApprovalId]},null,{version:1,revokedIds:['invalid']}])assert.throws(()=>verifyMigrationPermit(d,a,revoked,opts));
});
