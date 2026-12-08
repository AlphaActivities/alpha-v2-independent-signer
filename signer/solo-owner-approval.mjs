import {assertOvernightGrantV3} from './overnight-grant-v3.mjs';

// This is an approval gate, not a signer. It consumes authenticated GitHub
// Actions API responses fetched directly inside the protected signing job.
// The existing Ed25519 pin and private key stay in the separate signer workflow.
const OWNER='AlphaActivities';
const REPO='AlphaActivities/alpha-v2-independent-signer';
const WORKFLOW='Protected overnight development authorization v3';
const ENVIRONMENT='alpha-v2-signing';
const SHA40=/^[0-9a-f]{40}$/;
const fail=()=>{throw Error('Protected solo owner GitHub approval was not verified')};

// GitHub record structure: GET .../actions/runs/{run_id} and
// GET .../actions/runs/{run_id}/approvals.
// Never accept these records from a caller HTTP request, task manifest, AI
// proposal or committed file. Only the trusted server-side GitHub API fetch.
export function assertSoloOwnerApprovalEvidence({grant,requestPath,run,
 approvals,expectedRunId,expectedCommit}={}){
 assertOvernightGrantV3(grant);
 if(typeof requestPath!=='string'||
  requestPath!==`policies/overnight/${grant.batchId}.request.json`||
  typeof expectedRunId!=='string'||!/^[1-9]\d*$/.test(expectedRunId)||
  typeof expectedCommit!=='string'||!SHA40.test(expectedCommit))fail();
 if(!run||typeof run!=='object'||Array.isArray(run)||
  String(run.id)!==expectedRunId||
  run.name!==WORKFLOW||
  run.event!=='workflow_dispatch'||
  run.head_branch!=='main'||run.head_sha!==expectedCommit||
  run.repository?.full_name!==REPO||
  run.actor?.login!==OWNER||
  run.status!=='in_progress'||run.conclusion!==null||
  run.run_attempt!==1)fail();
 if(!Array.isArray(approvals)||approvals.length<1)fail();
 const related=approvals.filter(x=>x&&Array.isArray(x.environments)&&
  x.environments.some(e=>e?.name===ENVIRONMENT));
 // No rejected or bypassed review of this environment may be accepted.
 if(related.length!==1||related[0].state!=='approved'||
  related[0].user?.login!==OWNER)fail();
 const env=related[0].environments.filter(e=>e?.name===ENVIRONMENT);
 if(env.length!==1||env[0].can_admins_bypass!==false)fail();
 return Object.freeze({
  approved:true,owner:OWNER,grantId:grant.grantId,batchId:grant.batchId,
  reviewedRunId:expectedRunId,reviewedCommit:expectedCommit,
  environment:ENVIRONMENT,productionAllowed:false,additionalSpend:0
 });
}
