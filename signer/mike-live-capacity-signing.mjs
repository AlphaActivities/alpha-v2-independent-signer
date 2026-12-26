// Protected v3 install-only signer. Not an executor. Never runs SQL or changes any environment.
import {createHash,createPrivateKey,createPublicKey,sign,verify} from 'node:crypto';
import {readFileSync,writeFileSync,appendFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {assertDispatch} from './mike-owner-policy-v2.mjs';
import {makeDecision as oldReadDecision,verifyPrerequisites as verifyStandingRead} from './mike-storage-migration-permit.mjs';
import {makeLiveCapacityDecision,verifyLiveCapacitySource,verifyLiveCapacityApproval,liveCapacityApprovalComment,liveCapacityManifest,verifyLiveCapacityPermit} from './mike-live-capacity-permit.mjs';
const repo='AlphaActivities/alpha-v2-independent-signer',owner=208182325,workflow='.github/workflows/protected-mike-dormant-capacity-install.yml';
const fingerprint='5bfdd281d8f1eefb0431ac10db3c0a27ffaaa991bf20853a0e62ecae179865aa';
const path='policies/mike-live-capacity-install-v3.signed.json',prefix='refs/heads/publish/mike-live-capacity-install-v3-';
const sha=x=>createHash('sha256').update(x).digest('hex');
const fail=m=>{throw Error(m);};
const positive=n=>Number.isSafeInteger(n)&&n>0;
async function mainHead(api,decision){
 const r=await api('repos/'+repo+'/git/ref/heads/main');
 if(r?.ref!=='refs/heads/main'||r.object?.type!=='commit'||r.object.sha!==decision.signerSourceCommit)fail('Signer main changed during protected approval');
}
export async function verifySigningEnvironment(api){
 const base='repos/'+repo+'/environments/alpha-v2-signing';
 const e=await api(base);
 const required=e?.protection_rules?.filter(r=>r.type==='required_reviewers');
 if(e?.name!=='alpha-v2-signing'||required?.length!==1||required[0].prevent_self_review!==false||required[0].reviewers?.length!==1||required[0].reviewers[0].type!=='User'||required[0].reviewers[0].reviewer?.id!==owner||e.can_admins_bypass===true||e.deployment_branch_policy?.custom_branch_policies!==true||e.deployment_branch_policy?.protected_branches!==false)fail('Protected environment does not match reviewed single-owner main-only setup');
 // The REST response may omit admin bypass and policy type. Never claim those omitted fields verified.
 // Independent current UI verification is required before dispatch; actual exact owner approval history is mandatory at sign.
 const b=await api(base+'/deployment-branch-policies?per_page=100');
 if(b?.total_count!==1||b.branch_policies?.length!==1||b.branch_policies[0].name!=='main'||(b.branch_policies[0].type!==undefined&&b.branch_policies[0].type!=='branch'))fail('Protected environment must be main branch only');
}
export async function verifyNoPriorLiveSigning(api,decision){
 const policy=await api('repos/'+repo+'/contents/policies?ref='+decision.signerSourceCommit);
 if(!Array.isArray(policy)||policy.some(p=>p.path===path))fail('Live permit already published or policy inventory unavailable');
 const refs=await api('repos/'+repo+'/git/matching-refs/heads/publish/mike-live-capacity-install-v3-');
 if(!Array.isArray(refs)||refs.length!==0)fail('Prior live permit publication branch must be reconciled');
 const w=await api('repos/'+repo+'/actions/workflows/protected-mike-dormant-capacity-install.yml');
 if(w?.path!==workflow||w.state!=='active'||!positive(w.id))fail('Exact workflow unavailable');
 const runs=await api('repos/'+repo+'/actions/workflows/'+w.id+'/runs?event=workflow_dispatch&per_page=100');
 if(!Array.isArray(runs?.workflow_runs)||runs.total_count!==runs.workflow_runs.length||runs.total_count>100||runs.workflow_runs.filter(r=>r.id===decision.protectedApprovalRunId).length!==1)fail('Complete workflow history unavailable');
 const current=runs.workflow_runs.find(r=>r.id===decision.protectedApprovalRunId);
 if(current?.repository?.full_name!==repo||current.workflow_id!==w.id||current.path!==workflow||current.head_sha!==decision.signerSourceCommit||current.head_branch!=='main'||current.event!=='workflow_dispatch'||current.run_attempt!==1||current.actor?.id!==owner||current.triggering_actor?.id!==owner||current.status!=='in_progress')fail('Exact active owner run mismatch');
 for(const r of runs.workflow_runs){
  if(r.id===decision.protectedApprovalRunId)continue;
  if(r.status!=='completed'||!positive(r.id)||!positive(r.run_attempt)||r.repository?.full_name!==repo||r.workflow_id!==w.id||r.path!==workflow||r.head_sha!==decision.signerSourceCommit||r.head_branch!=='main'||r.event!=='workflow_dispatch'||r.actor?.id!==owner||r.triggering_actor?.id!==owner)fail('Another live signing request or historical source remains unresolved');
  // A formerly started sign job is ambiguous (even if upload/publication failed). Require a separately reviewed renewal rather than sign twice.
  if(r.run_attempt>10)fail('Too many historical attempts to establish complete signing history');
  for(let attempt=1;attempt<=r.run_attempt;attempt++){
   const j=await api('repos/'+repo+'/actions/runs/'+r.id+'/attempts/'+attempt+'/jobs?per_page=100');
   const names=Array.isArray(j?.jobs)?j.jobs.map(x=>x.name).sort().join(','):'';
   if(!Array.isArray(j?.jobs)||j.total_count!==j.jobs.length||!(names==='disabled'||names==='preflight,prepare-publication,sign')||j.jobs.some(x=>x.run_id!==r.id||x.status!=='completed'||(x.name==='sign'&&x.conclusion!=='skipped')))fail('Historical signing attempt must be independently reconciled');
  }
 }
}
export async function verifyLiveSigningPrerequisites(decision,api,{now=Date.now()}={}){
 await mainHead(api,decision);
 await verifySigningEnvironment(api);
 await verifyNoPriorLiveSigning(api,decision);
 const prior=oldReadDecision({decision:'APPROVE EXACT MIKE 8019 STORAGE MIGRATION'},decision.protectedApprovalRunId,decision.signerSourceCommit);
 const revocations=await verifyStandingRead(prior,api,{now});
 if(revocations.revokedIds.includes(decision.permitId))fail('Proposed permit ID already revoked');
 await verifyLiveCapacitySource(decision,api);
 await mainHead(api,decision);
 return revocations;
}
export function signLiveCapacityInstall(decision,keyPem,{now=Date.now(),expectedFingerprint=fingerprint}={}){
 const key=createPrivateKey(keyPem),pub=createPublicKey(key),spki=pub.export({format:'der',type:'spki'});
 if(key.asymmetricKeyType!=='ed25519'||sha(spki)!==expectedFingerprint)fail('Wrong protected signing key');
 const bytes=Buffer.from(JSON.stringify(liveCapacityManifest(decision,now))),sig=sign(null,bytes,key);
 if(!verify(null,bytes,pub,sig))fail('Signature self-check failed');
 return {manifest:bytes.toString('base64'),signature:sig.toString('base64'),publicKeySpki:spki.toString('base64')};
}
async function main(){
 const mode=process.argv[2],env=process.env,event=JSON.parse(readFileSync(env.GITHUB_EVENT_PATH,'utf8'));
 assertDispatch(event,env);
 const d=makeLiveCapacityDecision(event.inputs,Number(env.GITHUB_RUN_ID),env.GITHUB_SHA);
 const token=env.GH_TOKEN;if(!token)fail('Authenticated GitHub reader required');
 const api=async path=>{
  const r=await fetch('https://api.github.com/'+path,{method:'GET',headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'alpha-v2-mike-live-capacity-signer','Cache-Control':'no-store'},cache:'no-store',redirect:'error',signal:AbortSignal.timeout(15000)});
  if(!r.ok)fail('GitHub verification failed: '+r.status);return r.json();
 };
 const revocations=await verifyLiveSigningPrerequisites(d,api);
 if(mode==='preflight'){
  appendFileSync(env.GITHUB_STEP_SUMMARY,'### Exact dormant live installation ONLY\n\nProject: '+d.projectRef+'\n\nFinal SQL SHA-256: '+d.packageSha256+'\n\nACL fingerprint: '+d.aclDigest+'\n\nPermit nonce: '+d.permitId+'\n\nFour NOLOGIN roles, one dormant capacity schema and atomic installation receipt only. Includes bounded temporary SHARE locks; no activation, quota assertion, execution, storage overwrite, customer data or paid resources. Review exact package before deciding. Copy the exact environment approval comment:\n\n```text\n'+liveCapacityApprovalComment(d)+'\n```\n');
  return;
 }
 if(!['sign','verify'].includes(mode))fail('Invalid signer mode');
 verifyLiveCapacityApproval(await api('repos/'+repo+'/actions/runs/'+d.protectedApprovalRunId+'/approvals'),d);
 await mainHead(api,d);
 if(mode==='verify'){
  verifyLiveCapacityPermit(d,JSON.parse(readFileSync('mike-live-capacity-install-v3.signed.json','utf8')),revocations);
  return;
 }
 const key=env.SIGNER_PRIVATE_KEY;delete env.SIGNER_PRIVATE_KEY;
 if(!key)fail('Protected signing key unavailable');
 const artifact=signLiveCapacityInstall(d,key);
 verifyLiveCapacityPermit(d,artifact,revocations);
 writeFileSync('mike-live-capacity-install-v3.signed.json',JSON.stringify(artifact,null,2)+'\n',{flag:'wx',mode:0o600});
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)await main();
