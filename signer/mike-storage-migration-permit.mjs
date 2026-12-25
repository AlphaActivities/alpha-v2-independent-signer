// Separate protected decision for the exact Mike 8019 additive storage policies.
// This signer cannot connect to Supabase, apply SQL, capture, launch or deploy.
import {createHash,createPrivateKey,createPublicKey,sign,verify,randomBytes} from 'node:crypto';
import {readFileSync,writeFileSync,appendFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {assertDispatch,parseDecision,verifyPublication,verifyMachineDecision,verifyOwnerHistory} from './mike-owner-policy-v2.mjs';
const repo='AlphaActivities/alpha-v2-independent-signer';
const engine='AlphaActivities/aksarbenlocksmiths';
const base='8b3edc77426fd201f240b6bf8097d1817c27b783';
const bundle='6b8ba1395355b200c537e2502645f012fde0247a55a6fc2c17bab2d1d073d0d4';
const standingId='eeefd4656da83c3fba784465d604e4f58743e97ad5141e7b5ed54716cface3fa';
const fingerprint='5bfdd281d8f1eefb0431ac10db3c0a27ffaaa991bf20853a0e62ecae179865aa';
const ownerId=208182325, standingRun=51097993758, period=24*60*60*1000;
const hex40=/^[a-f0-9]{40}$/,hex64=/^[a-f0-9]{64}$/;
const digest=x=>createHash('sha256').update(x).digest('hex');
const integer=x=>Number.isSafeInteger(x)&&x>0;
const fail=s=>{throw Error(s);};
const keys=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const bytes=x=>{if(typeof x!=='string'||!x.length||x.length>200000)fail('Invalid encoded bytes'); const b=Buffer.from(x,'base64');if(b.toString('base64')!==x)fail('Invalid base64');return b;};
const readJson=x=>JSON.parse(bytes(x).toString('utf8'));
const files=Object.freeze([
 Object.freeze({path:'tools/development-engine-v2/command-center/mike-fresh-baseline-storage.review.sql',sha256:'d406d179f18be128a7a76489d6ea31306fa37a67cf181aeafd59d6872297c616'}),
 Object.freeze({path:'tools/development-engine-v2/command-center/mike-fresh-baseline-bucket.review.sql',sha256:'c7fa11b5dd2647ada35ce784a0828ca5cc62018f1ecb8c94967521483cd95bdf'})
]);
export function makeDecision(inputs,runId,sourceCommit){
 if(!keys(inputs,['decision'])||inputs.decision!=='APPROVE EXACT MIKE 8019 STORAGE MIGRATION'||!integer(runId)||!hex40.test(sourceCommit))fail('Explicit owner migration decision required');
 if(digest(JSON.stringify(files))!==bundle)fail('Pinned file digest mismatch');
 return Object.freeze({kind:'alpha-v2-mike-8019-storage-migration-v1',ownerId,repository:engine,assignmentId:'8019',scope:'mike-private-staging',projectRef:'zkmpjxqalntloinlaxmh',bucket:'alpha-v2-mike-evidence',reviewedCommit:base,migrationDigest:bundle,files,standingApprovalId:standingId,standingApprovalRunId:standingRun,liveReviewInstance:'mike-8019-standing-review-v2-51097993758-header',protectedApprovalRunId:runId,signerSourceCommit:sourceCommit,operation:'apply-reviewed-three-additive-storage-policies-once',productionAllowed:false,customerDataAccess:false,additionalSpendCents:0,executionAuthorized:false,capacityMigrationAuthorized:false});
}
function canonicalDecision(d){const expected=makeDecision({decision:'APPROVE EXACT MIKE 8019 STORAGE MIGRATION'},d?.protectedApprovalRunId,d?.signerSourceCommit);if(JSON.stringify(d)!==JSON.stringify(expected))fail('Noncanonical migration decision');return expected;}
export function approvalComment(d){return 'APPROVE MIGRATION MIKE 8019 '+digest(JSON.stringify(canonicalDecision(d)));}
export function verifyMigrationHistory(history,d){
 if(!Array.isArray(history))fail('Migration approval history unavailable');
 const h=history.filter(x=>x?.environments?.some(e=>e.name==='alpha-v2-signing'));
 if(h.length!==1||h[0].state!=='approved'||h[0].user?.id!==ownerId||h[0].comment!==approvalComment(d))fail('Exact protected migration approval comment required');
}
async function fileAt(api,path,head){
 const r=await api('repos/'+repo+'/contents/'+path+'?ref='+head);
 if(r?.path!==path||r.type!=='file'||r.encoding!=='base64'||typeof r.content!=='string')fail('Missing exact signer file');
 return readJson(r.content.replace(/\s/g,''));
}
async function mainHead(api){
 const r=await api('repos/'+repo+'/git/ref/heads/main');
 if(r?.ref!=='refs/heads/main'||r.object?.type!=='commit'||!hex40.test(r.object.sha))fail('Signer main unavailable');
 return r.object.sha;
}
export async function verifyPrerequisites(d,api,{now=Date.now()}={}){
 canonicalDecision(d);
 const current=await mainHead(api);
 if(current!==d.signerSourceCommit)fail('Signer main changed during approval');
 const policy=await fileAt(api,'policies/mike-owner-policy-v2.signed.json',current);
 const revocations=await fileAt(api,'policies/revocations.json',current);
 const m=readJson(policy.manifest);
 const original=parseDecision({reviewed_commit:base,migration_digest:bundle,fresh_baseline:'APPROVE STANDING FRESH BASELINE 8019',checks_json:JSON.stringify(m.checks)},standingRun);
 if(verifyPublication(original,policy,revocations,{now})!==standingId)fail('Standing approval identity changed');
 const originalRun=await api('repos/'+repo+'/actions/runs/'+standingRun);
 if(originalRun?.id!==standingRun||originalRun.repository?.full_name!==repo||originalRun.workflow_id!==464110953||originalRun.head_branch!=='main'||originalRun.event!=='workflow_dispatch'||originalRun.status!=='completed'||originalRun.conclusion!=='success'||originalRun.run_attempt!==1||originalRun.actor?.id!==ownerId||originalRun.triggering_actor?.id!==ownerId)fail('Standing protected run mismatch');
 const j=await api('repos/'+repo+'/actions/runs/'+standingRun+'/attempts/1/jobs?per_page=100');
 if(j?.total_count!==3||j.jobs?.length!==3||['preflight','sign','prepare-publication'].some(n=>j.jobs.filter(x=>x.name===n&&x.run_id===standingRun&&x.status==='completed'&&x.conclusion==='success').length!==1))fail('Standing job evidence missing');
 verifyOwnerHistory(await api('repos/'+repo+'/actions/runs/'+standingRun+'/approvals'),original);
 await verifyMachineDecision(original,api);
 if(await mainHead(api)!==current)fail('Signer main drift during verification');
 return revocations;
}
function canonicalPermit(d,id,issuedAt){
 canonicalDecision(d);if(!hex64.test(id)||!integer(issuedAt)||!integer(issuedAt+period))fail('Invalid permit identity');
 return {...d,permitId:id,issuedAt,expiresAt:issuedAt+period,migrationAuthorized:true,singleApplication:true};
}
export function signMigrationPermit(d,privateKey,{now=Date.now(),expectedFingerprint=fingerprint}={}){
 const key=createPrivateKey(privateKey),pub=createPublicKey(key),spki=pub.export({format:'der',type:'spki'});
 if(key.asymmetricKeyType!=='ed25519'||digest(spki)!==expectedFingerprint)fail('Wrong protected signing key');
 const manifest=Buffer.from(JSON.stringify(canonicalPermit(d,randomBytes(32).toString('hex'),now))),sig=sign(null,manifest,key);
 if(!verify(null,manifest,pub,sig))fail('Signature self-check failed');
 return {manifest:manifest.toString('base64'),signature:sig.toString('base64'),publicKeySpki:spki.toString('base64')};
}
export function verifyMigrationPermit(d,artifact,revocations,{now=Date.now(),expectedFingerprint=fingerprint}={}){
 if(!keys(artifact,['manifest','signature','publicKeySpki']))fail('Invalid permit envelope');
 const spki=bytes(artifact.publicKeySpki),manifest=bytes(artifact.manifest),sig=bytes(artifact.signature);
 if(digest(spki)!==expectedFingerprint||sig.length!==64||!verify(null,manifest,createPublicKey({key:spki,type:'spki',format:'der'}),sig))fail('Invalid permit signature');
 const m=JSON.parse(manifest);
 const expected=canonicalPermit(d,m.permitId,m.issuedAt);
 if(!manifest.equals(Buffer.from(JSON.stringify(expected)))||!integer(now)||now<m.issuedAt||now>=m.expiresAt)fail('Permit scope or freshness mismatch');
 if(revocations?.version!==1||!Array.isArray(revocations.revokedIds)||revocations.revokedIds.some(x=>typeof x!=='string'||!hex64.test(x))||revocations.revokedIds.includes(m.permitId)||revocations.revokedIds.includes(standingId))fail('Permit or standing policy revoked or ledger unavailable');
 return Object.freeze(expected);
}
async function main(){
 const mode=process.argv[2],env=process.env,event=JSON.parse(readFileSync(env.GITHUB_EVENT_PATH,'utf8'));
 assertDispatch(event,env);
 const d=makeDecision(event.inputs,Number(env.GITHUB_RUN_ID),env.GITHUB_SHA),token=env.GH_TOKEN;
 if(!token)fail('Authenticated GitHub reader required');
 const api=async path=>{
  const res=await fetch('https://api.github.com/'+path,{method:'GET',headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'alpha-v2-mike-storage-migration-signer','Cache-Control':'no-store'},cache:'no-store',redirect:'error',signal:AbortSignal.timeout(15000)});
  if(!res.ok)fail('GitHub verification failed: '+res.status);return res.json();
 };
 const revocations=await verifyPrerequisites(d,api);
 if(mode==='preflight'){
  appendFileSync(env.GITHUB_STEP_SUMMARY,'### Mike 8019 exact storage migration only\n\nProject: '+d.projectRef+'\n\nBundle: '+d.migrationDigest+'\n\nApplies only three additive private storage policies; no SQL is run here, no capacity migration, no assignment execution, $0 additional spend. The permanent owner policy is unchanged. The one-time migration permit has 24-hour freshness. Copy the exact protected environment approval comment:\n\n```text\n'+approvalComment(d)+'\n```\n');
  return;
 }
 if(!['sign','verify'].includes(mode))fail('Invalid migration signer mode');
 verifyMigrationHistory(await api('repos/'+repo+'/actions/runs/'+d.protectedApprovalRunId+'/approvals'),d);
 if(await mainHead(api)!==d.signerSourceCommit)fail('Signer main changed before signing');
 if(mode==='verify'){verifyMigrationPermit(d,JSON.parse(readFileSync('mike-8019-storage-migration.signed.json','utf8')),revocations);return;}
 const key=env.SIGNER_PRIVATE_KEY;delete env.SIGNER_PRIVATE_KEY;
 if(!key)fail('Protected signing key unavailable');
 const artifact=signMigrationPermit(d,key);
 verifyMigrationPermit(d,artifact,revocations);
 writeFileSync('mike-8019-storage-migration.signed.json',JSON.stringify(artifact,null,2)+'\n',{flag:'wx',mode:0o600});
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)await main();
