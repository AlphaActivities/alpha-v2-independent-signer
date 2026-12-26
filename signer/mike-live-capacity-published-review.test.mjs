import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {makeLiveCapacityDecision,liveDecisionText,liveCapacityManifest,liveCapacityApprovalComment} from './mike-live-capacity-permit.mjs';
import {reviewedAclDigest} from './mike-live-capacity-acl-review.mjs';
import {reviewLivePublicationMetadata,verifyPublishedLiveCapacityPermit} from './mike-live-capacity-published-review.mjs';
const repo='AlphaActivities/alpha-v2-independent-signer',path='policies/mike-live-capacity-install-v3.signed.json',wf='.github/workflows/protected-mike-dormant-capacity-install.yml';
const source='a'.repeat(40),main='b'.repeat(40),merge='c'.repeat(40),pubHead='d'.repeat(40),runId=12345,owner=208182325,now=Date.UTC(2026,11,26),prNumber=51;
const decision=makeLiveCapacityDecision({decision:liveDecisionText,permit_id:'f'.repeat(64),acl_digest:reviewedAclDigest},runId,source);
const branch='publish/mike-live-capacity-install-v3-'+runId;
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const manifest=Buffer.from(JSON.stringify(liveCapacityManifest(decision,now-10000)));
const artifact={manifest:manifest.toString('base64'),signature:sign(null,manifest,privateKey).toString('base64'),publicKeySpki:publicKey.export({format:'der',type:'spki'}).toString('base64')};
const bytes=Buffer.from(JSON.stringify(artifact));
const blob=createHash('sha1').update(Buffer.from('blob '+bytes.length+'\0')).update(bytes).digest('hex');
const names=['preflight','sign','prepare-publication'];
function fixture(p){
 if(p.endsWith('/git/ref/heads/main'))return {ref:'refs/heads/main',object:{type:'commit',sha:main}};
 if(p.includes('/contents/')){assert.ok(p.endsWith('?ref='+main)||p.endsWith('?ref='+pubHead));return {path,type:'file',encoding:'base64',size:bytes.length,sha:blob,content:bytes.toString('base64')};}
 if(p.includes('/compare/')){const older=p.split('/compare/')[1].split('...')[0];return {status:'ahead',merge_base_commit:{sha:older},ahead_by:1,behind_by:0};}
 if(p.endsWith('/actions/workflows/protected-mike-dormant-capacity-install.yml'))return {id:123,path:wf,state:'active'};
 if(p.endsWith('/actions/runs/'+runId))return {id:runId,workflow_id:123,path:wf,repository:{full_name:repo},head_sha:source,head_branch:'main',event:'workflow_dispatch',run_attempt:1,run_started_at:new Date(now-60000).toISOString(),status:'completed',conclusion:'success',actor:{id:owner},triggering_actor:{id:owner}};
 if(p.includes('/attempts/1/jobs?'))return {total_count:3,jobs:names.map((name,i)=>({name,run_id:runId,status:'completed',conclusion:'success',started_at:new Date(now+[-50000,-20000,-4000][i]).toISOString(),completed_at:new Date(now+[-30000,-5000,-2000][i]).toISOString()}))};
 if(p.endsWith('/approvals'))return [{state:'approved',user:{id:owner},comment:liveCapacityApprovalComment(decision),environments:[{name:'alpha-v2-signing'}]}];
 if(p.includes('/pulls?'))return [{number:prNumber}];
 if(p.endsWith('/pulls/'+prNumber))return {number:prNumber,state:'closed',merged:true,merged_at:new Date(now-1000).toISOString(),merged_by:{id:owner},base:{ref:'main',repo:{full_name:repo}},head:{ref:branch,sha:pubHead,repo:{full_name:repo}},merge_commit_sha:merge,commits:1,changed_files:1};
 if(p.includes('/files?'))return [{filename:path,status:'added',sha:blob}];
 throw Error('Unexpected fixture API path '+p);
}
const review=async api=>reviewLivePublicationMetadata({api,decision,approvedSignerCommit:source,now});
test('synthetic exact protected metadata and owner-merged single artifact publication; no migration authorization',async()=>{
 const r=await review(async p=>fixture(p));
 assert.equal(r.publication.publicationPr,prNumber);assert.equal(r.artifactBlob,blob);assert.equal(r.migrationAuthorized,false);assert.equal(r.executionAuthorized,false);
});
for(const [label,mutate] of [
 ['inactive workflow',(p,r)=>p.includes('/actions/workflows/')?{...r,state:'disabled_manually'}:r],
 ['trigger actor',(p,r)=>p.endsWith('/actions/runs/'+runId)?{...r,triggering_actor:{id:2}}:r],
 ['wrong run source',(p,r)=>p.endsWith('/actions/runs/'+runId)?{...r,head_sha:main}:r],
 ['rerun',(p,r)=>p.endsWith('/actions/runs/'+runId)?{...r,run_attempt:2}:r],
 ['missing job',(p,r)=>p.includes('/jobs?')?{...r,total_count:2,jobs:r.jobs.slice(0,2)}:r],
 ['wrong comment',(p,r)=>p.endsWith('/approvals')?[{...r[0],comment:'APPROVE'}]:r],
 ['wrong reviewer',(p,r)=>p.endsWith('/approvals')?[{...r[0],user:{id:2}}]:r],
 ['unmerged',(p,r)=>p.endsWith('/pulls/'+prNumber)?{...r,merged:false}:r],
 ['wrong merger',(p,r)=>p.endsWith('/pulls/'+prNumber)?{...r,merged_by:{id:2}}:r],
 ['publication before protected completion',(p,r)=>p.endsWith('/pulls/'+prNumber)?{...r,merged_at:new Date(now-6000).toISOString()}:r],
 ['issue outside protected sign window',(p,r)=>p.includes('/jobs?')?{...r,jobs:r.jobs.map(j=>j.name==='sign'?{...j,started_at:new Date(now-9000).toISOString()}:j)}:r],
 ['additional file',(p,r)=>p.includes('/files?')?[...r,{filename:'extra'}]:r],
 ['artifact blob mismatch',(p,r)=>p.includes('/files?')?[{...r[0],sha:source}]:r],
 ['source ancestry',(p,r)=>p.includes('/compare/')?{...r,merge_base_commit:{sha:main}}:r],
 ['blob tampered',(p,r)=>p.includes('/contents/')?{...r,content:Buffer.from('bad').toString('base64')}:r],
 ])test('metadata fails closed: '+label,async()=>assert.rejects(()=>review(async p=>mutate(p,fixture(p)))));
test('main drift denies metadata and untrusted source pin denies before lookup',async()=>{
 let n=0;await assert.rejects(()=>review(async p=>p.endsWith('/git/ref/heads/main')&&++n===2?{ref:'refs/heads/main',object:{type:'commit',sha:merge}}:fixture(p)));
 let called=false;await assert.rejects(()=>verifyPublishedLiveCapacityPermit({api:async()=>{called=true;},approvedSignerCommit:'bad',now}));assert.equal(called,false);
});
