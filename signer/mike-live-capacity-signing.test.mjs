import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {makeLiveCapacityDecision,liveDecisionText,verifyLiveCapacityPermit} from './mike-live-capacity-permit.mjs';
import {reviewedAclDigest} from './mike-live-capacity-acl-review.mjs';
import {verifySigningEnvironment,verifyNoPriorLiveSigning,signLiveCapacityInstall} from './mike-live-capacity-signing.mjs';
const id=12345,source='a'.repeat(40),owner=208182325,now=Date.UTC(2026,11,26),decision=makeLiveCapacityDecision({decision:liveDecisionText,permit_id:'b'.repeat(64),acl_digest:reviewedAclDigest},id,source);
const {privateKey,publicKey}=generateKeyPairSync('ed25519'),pem=privateKey.export({format:'pem',type:'pkcs8'}),fp=createHash('sha256').update(publicKey.export({format:'der',type:'spki'})).digest('hex');
const opts={now,expectedFingerprint:fp},none={version:1,revokedIds:[]};
function fixture(p){
 if(p.endsWith('/environments/alpha-v2-signing'))return {name:'alpha-v2-signing',can_admins_bypass:false,protection_rules:[{type:'required_reviewers',prevent_self_review:false,reviewers:[{type:'User',reviewer:{id:owner}}]}],deployment_branch_policy:{custom_branch_policies:true,protected_branches:false}};
 if(p.includes('/deployment-branch-policies'))return {total_count:1,branch_policies:[{name:'main',type:'branch'}]};
 if(p.includes('/contents/policies?'))return [{path:'policies/revocations.json'}];
 if(p.includes('/git/matching-refs/'))return [];
 if(p.endsWith('/actions/workflows/protected-mike-dormant-capacity-install.yml'))return {id:543,path:'.github/workflows/protected-mike-dormant-capacity-install.yml',state:'active'};
 if(p.includes('/actions/workflows/543/runs?'))return {total_count:2,workflow_runs:[{id,status:'in_progress',run_attempt:1,repository:{full_name:'AlphaActivities/alpha-v2-independent-signer'},workflow_id:543,path:'.github/workflows/protected-mike-dormant-capacity-install.yml',head_sha:source,head_branch:'main',event:'workflow_dispatch',actor:{id:owner},triggering_actor:{id:owner}},{id:12344,status:'completed',run_attempt:2,repository:{full_name:'AlphaActivities/alpha-v2-independent-signer'},workflow_id:543,path:'.github/workflows/protected-mike-dormant-capacity-install.yml',head_sha:source,head_branch:'main',event:'workflow_dispatch',actor:{id:owner},triggering_actor:{id:owner}}]};
 if(p.includes('/jobs?'))return {total_count:3,jobs:[{name:'preflight',conclusion:'failure',run_id:12344,status:'completed'},{name:'sign',conclusion:'skipped',run_id:12344,status:'completed'},{name:'prepare-publication',conclusion:'skipped',run_id:12344,status:'completed'}]};
 throw Error('Unexpected fixture path '+p);
}
test('exact owner-only main-only signing environment',async()=>verifySigningEnvironment(async p=>fixture(p)));
for(const [label,mutate] of [
 ['admin bypass',(p,r)=>p.endsWith('/alpha-v2-signing')?{...r,can_admins_bypass:true}:r],
 ['reviewer drift',(p,r)=>p.endsWith('/alpha-v2-signing')?{...r,protection_rules:[]}:r],
 ['branch drift',(p,r)=>p.includes('/deployment-branch-policies')?{...r,branch_policies:[{name:'*'}]}:r],
 ])test('environment rejects '+label,async()=>assert.rejects(()=>verifySigningEnvironment(async p=>mutate(p,fixture(p)))));
test('current run and prior explicitly skipped sign attempts are allowed',async()=>verifyNoPriorLiveSigning(async p=>fixture(p),decision));
for(const [label,mutate] of [
 ['published permit',(p,r)=>p.includes('/contents/policies?')?[...r,{path:'policies/mike-live-capacity-install-v3.signed.json'}]:r],
 ['publication branch',(p,r)=>p.includes('/git/matching-refs/')?[{ref:'refs/heads/publish/mike-live-capacity-install-v3-1'}]:r],
 ['incomplete history',(p,r)=>p.includes('/workflows/543/runs?')?{...r,total_count:3}:r],
 ['unresolved prior run',(p,r)=>p.includes('/workflows/543/runs?')?{...r,workflow_runs:[r.workflow_runs[0],{...r.workflow_runs[1],status:'in_progress'}]}:r],
 ['wrong current actor',(p,r)=>p.includes('/workflows/543/runs?')?{...r,workflow_runs:[{...r.workflow_runs[0],actor:{id:1}},r.workflow_runs[1]]}:r],
 ['ambiguous earlier jobs',(p,r)=>p.includes('/attempts/1/jobs?')?{...r,total_count:0,jobs:[]}:r],
 ['unknown historical source',(p,r)=>p.includes('/workflows/543/runs?')?{...r,workflow_runs:[r.workflow_runs[0],{...r.workflow_runs[1],head_sha:'f'.repeat(40)}]}:r],
 ['unknown historical job',(p,r)=>p.includes('/attempts/1/jobs?')?{...r,total_count:4,jobs:[...r.jobs,{name:'other',status:'completed',run_id:12344}]}:r],
 ['historical first attempt signed despite skipped later attempt',(p,r)=>p.includes('/attempts/1/jobs?')?{...r,jobs:[r.jobs[0],{name:'sign',conclusion:'failure',run_id:12344,status:'completed'},r.jobs[2]]}:r],
 ])test('signing replay protection rejects '+label,async()=>assert.rejects(()=>verifyNoPriorLiveSigning(async p=>mutate(p,fixture(p)),decision)));
test('ephemeral signer validates exact package, refuses wrong production key',()=>{
 const a=signLiveCapacityInstall(decision,pem,opts);
 assert.equal(verifyLiveCapacityPermit(decision,a,none,opts).packageSha256,decision.packageSha256);
 assert.throws(()=>signLiveCapacityInstall(decision,pem,{now}));
 assert.throws(()=>verifyLiveCapacityPermit(decision,a,none,{now}));
});
