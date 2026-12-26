import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {makeCapacityDecision,capacityApprovalComment,verifyCapacityApproval,verifyCapacitySource,verifyCapacityPrerequisites,signCapacityPermit,verifyCapacityPermit} from './mike-dormant-capacity-install.mjs';
const input={decision:'APPROVE DISPOSABLE MIKE CAPACITY PACKAGE REVIEW'};
const d=makeCapacityDecision(input,12345,'a'.repeat(40));
const bytes=readFileSync(new URL('./fixtures/mike-capacity/mike-capacity-bootstrap.review.sql',import.meta.url));
const none={version:1,revokedIds:[]}, now=Date.UTC(2026,11,26);
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const pem=privateKey.export({format:'pem',type:'pkcs8'});
const fp=createHash('sha256').update(publicKey.export({format:'der',type:'spki'})).digest('hex');
const opts={now,expectedFingerprint:fp};
const signed=()=>signCapacityPermit(d,pem,opts);
const approved=()=>({state:'approved',user:{id:d.ownerId},comment:capacityApprovalComment(d),environments:[{name:'alpha-v2-signing'}]});
function api(p){
 if(p.endsWith('/pulls/37'))return {number:37,state:'open',draft:true,head:{sha:d.reviewedCommit,ref:'review/mike-free-tier-diagnostic',repo:{full_name:d.repository}},base:{sha:d.reviewBase,ref:'review/mike-capacity-dormant-bootstrap',repo:{full_name:d.repository}}};
 if(p.includes('/contents/'))return {type:'file',path:d.sqlPath,size:bytes.length,encoding:'base64',content:bytes.toString('base64')};
 const c=d.checks.find(x=>p.includes('/runs/'+x.runId));assert.ok(c);
 if(p.includes('/jobs?'))return {total_count:c.jobs.length,jobs:c.jobs.map(name=>({name,run_id:c.runId,status:'completed',conclusion:'success'}))};
 return {id:c.runId,repository:{full_name:d.repository},head_sha:d.reviewedCommit,workflow_id:c.workflowId,event:'pull_request',run_attempt:1,status:'completed',conclusion:'success'};
}
test('decision binds disabled installation only, distinct from storage approval or execution',()=>{
 assert.equal(d.projectRef,'zkmpjxqalntloinlaxmh');assert.equal(d.roles.length,4);
 for(const field of ['productionAllowed','customerDataAccess','activationAuthorized','executionAuthorized','providerQuotaVerified','loginCredentialsAuthorized'])assert.equal(d[field],false);
 assert.equal(d.additionalSpendCents,0);assert.equal(d.sqlBytes,bytes.length);assert.notEqual(capacityApprovalComment(d),capacityApprovalComment(makeCapacityDecision(input,12346,'a'.repeat(40))));
 for(const v of [{decision:'DENY'},{decision:'APPROVE EXACT MIKE 8019 STORAGE MIGRATION'},{...input,executionAuthorized:true}])assert.throws(()=>makeCapacityDecision(v,12345,'a'.repeat(40)));
 assert.throws(()=>capacityApprovalComment({...d,activationAuthorized:true}));
});
test('exact owner protected approval only',()=>{
 verifyCapacityApproval([approved()],d);
 for(const h of [[],[approved(),approved()],[{...approved(),state:'rejected'}],[{...approved(),comment:'APPROVE MIGRATION MIKE 8019'}],[{...approved(),user:{id:1}}],[{...approved(),environments:[{name:'other'}]}]])assert.throws(()=>verifyCapacityApproval(h,d));
});
test('exact SQL, PR stack and complete CI jobs independently read',async()=>{await verifyCapacitySource(d,async p=>api(p));});
for(const [label,mutate] of [
 ['source drift',(p,r)=>p.endsWith('/pulls/37')?{...r,head:{...r.head,sha:'b'.repeat(40)}}:r],
 ['base drift',(p,r)=>p.endsWith('/pulls/37')?{...r,base:{...r.base,sha:'b'.repeat(40)}}:r],
 ['SQL corruption',(p,r)=>p.includes('/contents/')?{...r,content:'YQ=='}:r],
 ['failed check',(p,r)=>p.includes('/runs/')&&!p.includes('/jobs?')?{...r,conclusion:'failure'}:r],
 ['wrong exact head',(p,r)=>p.includes('/runs/')&&!p.includes('/jobs?')?{...r,head_sha:'b'.repeat(40)}:r],
 ['rerun',(p,r)=>p.includes('/runs/')&&!p.includes('/jobs?')?{...r,run_attempt:2}:r],
 ['missing jobs',(p,r)=>p.includes('/jobs?')?{...r,total_count:0,jobs:[]}:r],
 ])test('fail closed: '+label,async()=>assert.rejects(()=>verifyCapacitySource(d,async p=>mutate(p,api(p)))));
test('permit signature has one-time installation scope, not activation authority',()=>{
 const a=signed(),p=verifyCapacityPermit(d,a,none,opts);
 assert.equal(p.migrationAuthorized,false);assert.equal(p.packageReviewAuthorized,true);assert.equal(p.liveExecutorAuthorized,false);assert.equal(p.packageTarget,'disposable-fixture-only');assert.equal(p.singleApplication,true);assert.equal(p.activationAuthorized,false);assert.equal(p.executionAuthorized,false);assert.equal(p.providerQuotaVerified,false);assert.equal(p.expiresAt-now,86400000);
});
test('reject expired/future, tampered or wrong key, decision, revocation',()=>{
 const a=signed(),p=verifyCapacityPermit(d,a,none,opts);
 assert.throws(()=>signCapacityPermit(d,pem,{now}));
 for(const n of [now-1,now+86400000])assert.throws(()=>verifyCapacityPermit(d,a,none,{...opts,now:n}));
 assert.throws(()=>verifyCapacityPermit(d,{...a,signature:Buffer.alloc(64).toString('base64')},none,opts));
 assert.throws(()=>verifyCapacityPermit(makeCapacityDecision(input,12346,'a'.repeat(40)),a,none,opts));
 for(const r of [null,{version:1,revokedIds:[p.permitId]},{version:1,revokedIds:[d.standingApprovalId]}])assert.throws(()=>verifyCapacityPermit(d,a,r,opts));
});

import {approvalComment as standingComment,parseDecision} from './mike-owner-policy-v2.mjs';
const oldPolicy=JSON.parse(readFileSync(new URL('../policies/mike-owner-policy-v2.signed.json',import.meta.url)));
const old=JSON.parse(Buffer.from(oldPolicy.manifest,'base64'));
const standing=parseDecision({reviewed_commit:old.reviewedCommit,migration_digest:old.migrationDigest,fresh_baseline:'APPROVE STANDING FRESH BASELINE 8019',checks_json:JSON.stringify(old.checks)},old.protectedApprovalRunId);
const oldNames=new Map([[450373096,['compile']],[443701406,['verify']],[456844118,['recovery-contract','capacity-ledger']],[456932057,['integrated']],[456850208,['review']],[456878365,['concurrency']],[459800496,['integrated-launch-contract','direct-postgresql-resume']],[456974232,['ledger']]]);
const signerRepo='AlphaActivities/alpha-v2-independent-signer';
function combinedApi(p){
 if(p.endsWith('/git/ref/heads/main'))return {ref:'refs/heads/main',object:{type:'commit',sha:d.signerSourceCommit}};
 if(p.includes('/contents/')&&!p.includes(d.sqlPath)){
  const [path,ref]=p.split('/contents/')[1].split('?ref=');
  const signerFile=p.startsWith('repos/'+signerRepo+'/');
  assert.equal(ref,signerFile?d.signerSourceCommit:old.reviewedCommit);
  const content=signerFile?Buffer.from(JSON.stringify(path.endsWith('revocations.json')?none:oldPolicy)):readFileSync(new URL('./fixtures/mike-8019/'+path.split('/').at(-1),import.meta.url));
  return {path,type:'file',encoding:'base64',content:content.toString('base64')};
 }
 const id=Number(p.match(/runs\/(\d+)/)?.[1]);
 const protectedRun=id===old.protectedApprovalRunId;
 const c=old.checks.find(x=>x.runId===id);
 if(protectedRun||c){
  if(p.endsWith('/approvals'))return [{state:'approved',user:{id:d.ownerId},comment:standingComment(standing),environments:[{name:'alpha-v2-signing'}]}];
  if(p.includes('/jobs?')){
   const names=protectedRun?['preflight','sign','prepare-publication']:oldNames.get(c.workflowId);
   return {total_count:names.length,jobs:names.map(name=>({name,run_id:id,status:'completed',conclusion:'success'}))};
  }
  return {id,repository:{full_name:protectedRun?signerRepo:d.repository},workflow_id:protectedRun?464110953:c.workflowId,head_sha:old.reviewedCommit,head_branch:'main',event:protectedRun?'workflow_dispatch':c.event,status:'completed',conclusion:'success',run_attempt:1,actor:{id:d.ownerId},triggering_actor:{id:d.ownerId}};
 }
 return api(p);
}
test('combined prerequisites verify existing standing decision plus distinct current package, not old storage permit',async()=>{
 const calls=[];
 assert.deepEqual(await verifyCapacityPrerequisites(d,async p=>{calls.push(p);return combinedApi(p);},{now}),none);
 assert.ok(calls.some(p=>p.includes('mike-owner-policy-v2.signed.json')));
 assert.ok(calls.some(p=>p.includes(d.sqlPath)));
 assert.ok(!calls.some(p=>p.includes('mike-8019-storage-migration.signed.json')));
});
test('combined prerequisites reject revoked standing decision and head drift',async()=>{
 await assert.rejects(()=>verifyCapacityPrerequisites(d,async p=>p.includes('revocations.json')?{...combinedApi(p),content:Buffer.from(JSON.stringify({version:1,revokedIds:[d.standingApprovalId]})).toString('base64')}:combinedApi(p),{now}));
 let count=0;
 await assert.rejects(()=>verifyCapacityPrerequisites(d,async p=>p.endsWith('/git/ref/heads/main')&&++count===4?{ref:'refs/heads/main',object:{type:'commit',sha:'b'.repeat(40)}}:combinedApi(p),{now}));
});
