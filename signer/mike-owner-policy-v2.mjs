// Protected owner decision proposal. No assignment execution authority.
import {createHash, createPrivateKey, createPublicKey, sign, verify, randomBytes} from 'node:crypto';
import {readFileSync,writeFileSync,appendFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
const engine='AlphaActivities/aksarbenlocksmiths', signer='AlphaActivities/alpha-v2-independent-signer', owner=208182325;
const fingerprint='5bfdd281d8f1eefb0431ac10db3c0a27ffaaa991bf20853a0e62ecae179865aa';
const hex64=/^[a-f0-9]{64}$/, hex40=/^[a-f0-9]{40}$/;
const originalManifest='82c04237483c2e89478310e3517e2cfc4ab3d7c7e4bf38b46b5d1c802251c43c';
const required=[
 [450373096,'pull_request',['compile']],[443701406,'pull_request',['verify']],
 [456844118,'pull_request',['recovery-contract','capacity-ledger']],[456932057,'pull_request',['integrated']],
 [456850208,'pull_request',['review']],[456878365,'pull_request',['concurrency']],
 [459800496,'pull_request',['integrated-launch-contract','direct-postgresql-resume']],
 [456974232,'push',['ledger']],[456844118,'push',['recovery-contract','capacity-ledger']]
];
const paths=['tools/development-engine-v2/command-center/mike-fresh-baseline-storage.review.sql','tools/development-engine-v2/command-center/mike-fresh-baseline-bucket.review.sql'];
const digest=x=>createHash('sha256').update(x).digest('hex');
const integer=x=>Number.isSafeInteger(x)&&x>0;
const fail=msg=>{throw Error(msg);};
const keys=(a,k)=>a&&typeof a==='object'&&!Array.isArray(a)&&Object.keys(a).sort().join(',')===k.slice().sort().join(',');
export function parseDecision(inputs,runId){
 if(!integer(runId)||!hex40.test(inputs?.reviewed_commit)||!hex64.test(inputs?.migration_digest)||inputs?.fresh_baseline!=='APPROVE STANDING FRESH BASELINE 8019')fail('Invalid explicit owner decision');
 let checks;try{checks=JSON.parse(inputs.checks_json);}catch{fail('Invalid checks JSON');}
 if(!Array.isArray(checks)||checks.length!==required.length)fail('Incomplete checks');
 const used=new Set();
 const ordered=required.map(([workflowId,event])=>{
   const match=checks.filter(c=>c?.workflowId===workflowId&&c.event===event);
   if(match.length!==1||!keys(match[0],['workflowId','event','runId'])||!integer(match[0].runId)||used.has(match[0].runId))fail('Invalid check reference');
   used.add(match[0].runId);return {workflowId,event,runId:match[0].runId};
 });
 return {reviewedCommit:inputs.reviewed_commit,migrationDigest:inputs.migration_digest,checks:ordered,protectedApprovalRunId:runId};
}
export function approvalComment(d){
 return 'APPROVE STANDING MIKE 8019 '+digest(JSON.stringify({reviewedCommit:d.reviewedCommit,migrationDigest:d.migrationDigest,checks:d.checks,protectedApprovalRunId:d.protectedApprovalRunId}));
}
export function migrationBundleDigest(files){
 if(!Array.isArray(files)||files.length!==paths.length||files.some((f,i)=>f.path!==paths[i]||!(f.bytes instanceof Uint8Array)||f.bytes.length===0||f.bytes.length>100000))fail('Invalid pinned storage migration bundle');
 return digest(JSON.stringify(files.map(f=>({path:f.path,sha256:digest(f.bytes)}))));
}
export async function verifyMachineDecision(d,api){
 const files=await Promise.all(paths.map(async path=>{
  const x=await api('repos/'+engine+'/contents/'+path+'?ref='+d.reviewedCommit);
  if(x?.encoding!=='base64'||x.path!==path||typeof x.content!=='string')fail('Missing exact migration file');
  return {path,bytes:Buffer.from(x.content.replace(/\s/g,''),'base64')};
 }));
 if(migrationBundleDigest(files)!==d.migrationDigest)fail('Migration bundle digest mismatch');
 for(const c of d.checks){
  const [,,names]=required.find(([id,event])=>id===c.workflowId&&event===c.event);
  const r=await api('repos/'+engine+'/actions/runs/'+c.runId);
  if(r?.id!==c.runId||r.repository?.full_name!==engine||r.head_sha!==d.reviewedCommit||r.workflow_id!==c.workflowId||r.event!==c.event||r.status!=='completed'||r.conclusion!=='success'||r.run_attempt!==1)fail('Exact workflow run mismatch');
  const j=await api('repos/'+engine+'/actions/runs/'+c.runId+'/attempts/'+r.run_attempt+'/jobs?per_page=100');
  if(!Array.isArray(j?.jobs)||j.total_count!==names.length||j.jobs.length!==names.length||names.some(n=>j.jobs.filter(x=>x.name===n&&x.status==='completed'&&x.conclusion==='success'&&x.run_id===c.runId).length!==1))fail('Required machine jobs missing or failed');
 }
}
export function verifyOwnerHistory(history,d){
 if(!Array.isArray(history))fail('Approval history unavailable');
 const relevant=history.filter(h=>h?.environments?.some(e=>e.name==='alpha-v2-signing'));
 if(relevant.length!==1||relevant[0].state!=='approved'||relevant[0].user?.id!==owner||relevant[0].comment!==approvalComment(d))fail('Exact owner approval comment required');
}
export function assertDispatch(event,env){
 if(env.GITHUB_REPOSITORY!==signer||env.GITHUB_REF!=='refs/heads/main'||env.GITHUB_EVENT_NAME!=='workflow_dispatch'||env.GITHUB_ACTOR_ID!==String(owner)||env.GITHUB_RUN_ATTEMPT!=='1'||event?.sender?.id!==owner)fail('Direct owner dispatch on protected main required');
}
export function makeSignedPolicy(d,privateKey,{now=Date.now(),expectedFingerprint=fingerprint}={}){
 const key=createPrivateKey(privateKey),spki=createPublicKey(key).export({format:'der',type:'spki'});
 if(key.asymmetricKeyType!=='ed25519'||digest(spki)!==expectedFingerprint||!integer(now))fail('Wrong protected signing key');
 const a={kind:'alpha-v2-mike-owner-policy-v2',approvalId:randomBytes(32).toString('hex'),ownerId:owner,repository:engine,assignmentId:'8019',originalManifest,reviewedCommit:d.reviewedCommit,migrationDigest:d.migrationDigest,scope:'mike-private-staging',productionAllowed:false,customerDataAccess:false,additionalSpendCents:0,historicalProvenanceVerified:false,freshBaselineApproved:true,protectedApprovalRunId:d.protectedApprovalRunId,issuedAt:now,validUntilRevoked:true,executionAuthorized:false,checks:d.checks};
 const bytes=Buffer.from(JSON.stringify(a)),signature=sign(null,bytes,key);
 if(!verify(null,bytes,createPublicKey(key),signature))fail('Signature self-check failed');
 return {manifest:bytes.toString('base64'),signature:signature.toString('base64'),publicKeySpki:spki.toString('base64')};
}
export function verifyPublication(d,artifact,revocations,{now=Date.now(),expectedFingerprint=fingerprint}={}){
 if(!keys(artifact,['manifest','signature','publicKeySpki']))fail('Invalid publication envelope');
 const spki=Buffer.from(artifact.publicKeySpki,'base64'),bytes=Buffer.from(artifact.manifest,'base64'),sig=Buffer.from(artifact.signature,'base64');
 if(digest(spki)!==expectedFingerprint||sig.length!==64||!verify(null,bytes,createPublicKey({key:spki,type:'spki',format:'der'}),sig))fail('Publication signature invalid');
 const a=JSON.parse(bytes);
 const expected={kind:'alpha-v2-mike-owner-policy-v2',approvalId:a.approvalId,ownerId:owner,repository:engine,assignmentId:'8019',originalManifest,reviewedCommit:d.reviewedCommit,migrationDigest:d.migrationDigest,scope:'mike-private-staging',productionAllowed:false,customerDataAccess:false,additionalSpendCents:0,historicalProvenanceVerified:false,freshBaselineApproved:true,protectedApprovalRunId:d.protectedApprovalRunId,issuedAt:a.issuedAt,validUntilRevoked:true,executionAuthorized:false,checks:d.checks};
 if(JSON.stringify(a)!==JSON.stringify(expected)||!hex64.test(a.approvalId)||!integer(a.issuedAt)||!integer(now)||a.issuedAt>now)fail('Publication scope or issuance mismatch');
 if(revocations?.version!==1||!Array.isArray(revocations.revokedIds)||revocations.revokedIds.some(x=>typeof x!=='string'||!hex64.test(x))||revocations.revokedIds.includes(a.approvalId))fail('Publication revoked or ledger unavailable');
 return a.approvalId;
}
async function main(){
 const mode=process.argv[2],event=JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH,'utf8'));
 assertDispatch(event,process.env);
 const d=parseDecision(event.inputs,Number(process.env.GITHUB_RUN_ID));
 const token=process.env.GH_TOKEN;if(!token)fail('Authenticated GitHub reader required');
 const api=async path=>{const res=await fetch('https://api.github.com/'+path,{headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'},redirect:'error',signal:AbortSignal.timeout(15000)});if(!res.ok)fail('GitHub verification failed: '+res.status);return res.json();};
 await verifyMachineDecision(d,api);
 if(mode==='preflight'){
  appendFileSync(process.env.GITHUB_STEP_SUMMARY,'### Standing owner policy (valid until revoked, not execution approval)\n\nReviewed commit: '+d.reviewedCommit+'\n\nStorage migration bundle: '+d.migrationDigest+'\n\nCopy exactly into the protected environment approval comment:\n\n```text\n'+approvalComment(d)+'\n```\n');
  return;
 }
 if(!['sign','verify'].includes(mode))fail('Invalid signer mode');
 const history=await api('repos/'+signer+'/actions/runs/'+d.protectedApprovalRunId+'/approvals');
 verifyOwnerHistory(history,d);
 if(mode==='verify'){verifyPublication(d,JSON.parse(readFileSync('mike-owner-policy-v2.signed.json','utf8')),JSON.parse(readFileSync('policies/revocations.json','utf8')));return;}
 const privateKey=process.env.SIGNER_PRIVATE_KEY;delete process.env.SIGNER_PRIVATE_KEY;
 if(!privateKey)fail('Protected key unavailable');
 const artifact=makeSignedPolicy(d,privateKey);
 writeFileSync('mike-owner-policy-v2.signed.json',JSON.stringify(artifact,null,2)+'\n',{flag:'wx',mode:0o600});
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href) await main();
