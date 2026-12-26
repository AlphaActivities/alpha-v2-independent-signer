// Review-only, separate protected decision for dormant Mike capacity installation.
// No SQL executor, activation, provider measurement, customer data or assignment execution.
import {createHash,createPrivateKey,createPublicKey,sign,verify,randomBytes} from 'node:crypto';
import {readFileSync,writeFileSync,appendFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {assertDispatch} from './mike-owner-policy-v2.mjs';
import {makeDecision as standingReadDecision,verifyPrerequisites as verifyStandingRead} from './mike-storage-migration-permit.mjs';

const signer='AlphaActivities/alpha-v2-independent-signer', engine='AlphaActivities/aksarbenlocksmiths';
const ownerId=208182325, standingId='eeefd4656da83c3fba784465d604e4f58743e97ad5141e7b5ed54716cface3fa';
const fingerprint='5bfdd281d8f1eefb0431ac10db3c0a27ffaaa991bf20853a0e62ecae179865aa';
const reviewedCommit='9b87c7b40369f6b2fd7b01492cf92edf9042ff8d', pr=37, base='cf6d77ffa62cea5a417f8cbf82d6b7dc94480590';
const sqlPath='tools/development-engine-v2/command-center/mike-capacity-bootstrap.review.sql';
const sqlSha256='58f6999d3618bd0fb82cdb35d12361a43348daf021d00e630ed4ab20c3c0461b', sqlBytes=13933;
const decisionText='APPROVE EXACT DORMANT MIKE CAPACITY INSTALLATION';
const h40=/^[a-f0-9]{40}$/,h64=/^[a-f0-9]{64}$/,period=86400000;
const sha=x=>createHash('sha256').update(x).digest('hex');
const int=x=>Number.isSafeInteger(x)&&x>0;
const keys=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const fail=m=>{throw Error(m);};
const b64=x=>{
 if(typeof x!=='string'||!x.length||x.length>200000)fail('Invalid bytes');
 const b=Buffer.from(x,'base64');if(b.toString('base64')!==x)fail('Noncanonical bytes');return b;
};
const checks=Object.freeze([
 Object.freeze({workflowId:456844118,runId:51877855643,jobs:Object.freeze(['recovery-contract','capacity-ledger','restricted-capacity-ledger','restricted-capacity-ports','dormant-capacity-bootstrap'])}),
 Object.freeze({workflowId:450373096,runId:51877855718,jobs:Object.freeze(['compile'])}),
 Object.freeze({workflowId:443701406,runId:51877855665,jobs:Object.freeze(['verify'])})
]);
export function makeCapacityDecision(inputs,runId,sourceCommit){
 if(!keys(inputs,['decision'])||inputs.decision!==decisionText||!int(runId)||typeof sourceCommit!=='string'||!h40.test(sourceCommit))fail('Exact owner installation decision required');
 return Object.freeze({kind:'alpha-v2-mike-dormant-capacity-install-v1',ownerId,repository:engine,scope:'mike-private-staging',projectRef:'zkmpjxqalntloinlaxmh',assignmentId:'8019',reviewedCommit,reviewPr:pr,reviewBase:base,sqlPath,sqlSha256,sqlBytes,checks,standingApprovalId:standingId,protectedApprovalRunId:runId,signerSourceCommit:sourceCommit,schema:'engine_v2_mike_capacity',roles:Object.freeze(['mike_capacity_owner_review','mike_capacity_telemetry_review','mike_capacity_reservation_review','mike_capacity_accounting_review']),operation:'install-exact-disabled-capacity-schema-once',productionAllowed:false,customerDataAccess:false,additionalSpendCents:0,activationAuthorized:false,executionAuthorized:false,providerQuotaVerified:false,loginCredentialsAuthorized:false});
}
function canonical(d){
 const e=makeCapacityDecision({decision:decisionText},d?.protectedApprovalRunId,d?.signerSourceCommit);
 if(JSON.stringify(d)!==JSON.stringify(e))fail('Noncanonical install decision');
 return e;
}
export function capacityApprovalComment(d){return 'APPROVE DORMANT MIKE CAPACITY INSTALL '+sha(JSON.stringify(canonical(d)));}
export function verifyCapacityApproval(history,d){
 if(!Array.isArray(history))fail('Approval history unavailable');
 const h=history.filter(x=>x?.environments?.some(e=>e.name==='alpha-v2-signing'));
 if(h.length!==1||h[0].state!=='approved'||h[0].user?.id!==ownerId||h[0].comment!==capacityApprovalComment(d))fail('Exact protected owner approval required');
}
export async function verifyCapacitySource(d,api){
 canonical(d);
 const pull=await api('repos/'+engine+'/pulls/'+pr);
 if(pull?.number!==pr||pull.state!=='open'||pull.draft!==true||pull.head?.sha!==reviewedCommit||pull.base?.sha!==base||pull.head?.ref!=='review/mike-free-tier-diagnostic'||pull.base?.ref!=='review/mike-capacity-dormant-bootstrap'||pull.head?.repo?.full_name!==engine||pull.base?.repo?.full_name!==engine)fail('Exact draft stack changed');
 const f=await api('repos/'+engine+'/contents/'+sqlPath+'?ref='+reviewedCommit);
 if(f?.type!=='file'||f.path!==sqlPath||f.encoding!=='base64'||typeof f.content!=='string'||f.size!==sqlBytes)fail('Exact SQL source missing');
 const b=b64(f.content.replace(/\s/g,''));
 if(b.length!==sqlBytes||sha(b)!==sqlSha256)fail('SQL bytes mismatch');
 for(const c of checks){
  const r=await api('repos/'+engine+'/actions/runs/'+c.runId);
  if(r?.id!==c.runId||r.repository?.full_name!==engine||r.head_sha!==reviewedCommit||r.workflow_id!==c.workflowId||r.event!=='pull_request'||r.run_attempt!==1||r.status!=='completed'||r.conclusion!=='success')fail('Exact installation workflow mismatch');
  const j=await api('repos/'+engine+'/actions/runs/'+c.runId+'/attempts/1/jobs?per_page=100');
  if(j?.total_count!==c.jobs.length||!Array.isArray(j.jobs)||j.jobs.length!==c.jobs.length||c.jobs.some(n=>j.jobs.filter(x=>x.name===n&&x.run_id===c.runId&&x.status==='completed'&&x.conclusion==='success').length!==1))fail('Required installation jobs missing or failed');
 }
 const again=await api('repos/'+engine+'/pulls/'+pr);
 if(again?.head?.sha!==reviewedCommit||again?.base?.sha!==base||again.state!=='open'||again.draft!==true)fail('Engine review drift');
}
async function mainHead(api,d){
 const r=await api('repos/'+signer+'/git/ref/heads/main');
 if(r?.ref!=='refs/heads/main'||r.object?.type!=='commit'||r.object.sha!==d.signerSourceCommit)fail('Signer main changed');
}
export async function verifyCapacityPrerequisites(d,api,{now=Date.now()}={}){
 canonical(d);
 await mainHead(api,d);
 // REUSE ONLY the read-only standing-policy verifier. No reuse or renewal of its consumed storage permit.
 const old=standingReadDecision({decision:'APPROVE EXACT MIKE 8019 STORAGE MIGRATION'},d.protectedApprovalRunId,d.signerSourceCommit);
 const revocations=await verifyStandingRead(old,api,{now});
 await verifyCapacitySource(d,api);
 await mainHead(api,d);
 return revocations;
}
function permit(d,id,issuedAt){
 canonical(d);if(typeof id!=='string'||!h64.test(id)||!int(issuedAt)||!int(issuedAt+period))fail('Invalid permit fields');
 return {...d,permitId:id,issuedAt,expiresAt:issuedAt+period,migrationAuthorized:true,singleApplication:true};
}
export function signCapacityPermit(d,keyPem,{now=Date.now(),expectedFingerprint=fingerprint}={}){
 const key=createPrivateKey(keyPem),pub=createPublicKey(key),spki=pub.export({format:'der',type:'spki'});
 if(key.asymmetricKeyType!=='ed25519'||sha(spki)!==expectedFingerprint)fail('Wrong protected key');
 const manifest=Buffer.from(JSON.stringify(permit(d,randomBytes(32).toString('hex'),now))),sig=sign(null,manifest,key);
 if(!verify(null,manifest,pub,sig))fail('Signature self-check failed');
 return {manifest:manifest.toString('base64'),signature:sig.toString('base64'),publicKeySpki:spki.toString('base64')};
}
export function verifyCapacityPermit(d,artifact,revocations,{now=Date.now(),expectedFingerprint=fingerprint}={}){
 if(!keys(artifact,['manifest','signature','publicKeySpki']))fail('Invalid permit envelope');
 const manifest=b64(artifact.manifest),sig=b64(artifact.signature),spki=b64(artifact.publicKeySpki);
 if(sha(spki)!==expectedFingerprint||sig.length!==64||!verify(null,manifest,createPublicKey({key:spki,type:'spki',format:'der'}),sig))fail('Invalid permit signature');
 const m=JSON.parse(manifest),expected=permit(d,m.permitId,m.issuedAt);
 if(!manifest.equals(Buffer.from(JSON.stringify(expected)))||!int(now)||now<m.issuedAt||now>=m.expiresAt)fail('Permit scope or freshness mismatch');
 if(revocations?.version!==1||!Array.isArray(revocations.revokedIds)||revocations.revokedIds.some(x=>typeof x!=='string'||!h64.test(x))||revocations.revokedIds.includes(m.permitId)||revocations.revokedIds.includes(standingId))fail('Permit or standing policy revoked or ledger unavailable');
 return Object.freeze(expected);
}
async function main(){
 const mode=process.argv[2],env=process.env,event=JSON.parse(readFileSync(env.GITHUB_EVENT_PATH,'utf8'));
 assertDispatch(event,env);
 const d=makeCapacityDecision(event.inputs,Number(env.GITHUB_RUN_ID),env.GITHUB_SHA),token=env.GH_TOKEN;
 if(!token)fail('Authenticated GitHub reader required');
 const api=async path=>{
  const r=await fetch('https://api.github.com/'+path,{method:'GET',headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'alpha-v2-mike-dormant-capacity-signer','Cache-Control':'no-store'},cache:'no-store',redirect:'error',signal:AbortSignal.timeout(15000)});
  if(!r.ok)fail('GitHub verification failed: '+r.status);return r.json();
 };
 const revocations=await verifyCapacityPrerequisites(d,api);
 if(mode==='preflight'){
  appendFileSync(env.GITHUB_STEP_SUMMARY,'### Dormant Mike capacity installation only\n\nProject: '+d.projectRef+'\n\nSQL SHA-256: '+d.sqlSha256+'\n\nFour NOLOGIN roles and a disabled, unpinned schema. No activation, measurement claim, execution, paid resource, or customer data. Requires fresh live catalog and separate atomic migration review. Copy exact protected approval comment:\n\n```text\n'+capacityApprovalComment(d)+'\n```\n');
  return;
 }
 if(!['sign','verify'].includes(mode))fail('Invalid capacity signer mode');
 verifyCapacityApproval(await api('repos/'+signer+'/actions/runs/'+d.protectedApprovalRunId+'/approvals'),d);
 await mainHead(api,d);
 if(mode==='verify'){verifyCapacityPermit(d,JSON.parse(readFileSync('mike-dormant-capacity-install.signed.json','utf8')),revocations);return;}
 const key=env.SIGNER_PRIVATE_KEY;delete env.SIGNER_PRIVATE_KEY;
 if(!key)fail('Protected signing key unavailable');
 const artifact=signCapacityPermit(d,key);
 verifyCapacityPermit(d,artifact,revocations);
 writeFileSync('mike-dormant-capacity-install.signed.json',JSON.stringify(artifact,null,2)+'\n',{flag:'wx',mode:0o600});
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)await main();
