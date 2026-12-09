import {assertOvernightGrantV4,v4RequestPath} from './overnight-grant-v4.mjs';

// Only authenticated GitHub Actions API evidence inside the protected workflow
// can satisfy this gate. No manifest, caller input, or PR approval can replace it.
const OWNER='AlphaActivities';
const REPO='AlphaActivities/alpha-v2-independent-signer';
const WORKFLOW='Protected overnight development reauthorization v4';
const ENVIRONMENT='alpha-v2-signing';
const SHA40=/^[a-f0-9]{40}$/;
const reject=()=>{throw Error('Protected v4 owner environment approval not verified')};
export function assertSoloOwnerApprovalEvidenceV4({grant,requestPath,run,
 approvals,expectedRunId,expectedCommit}={}) {
 assertOvernightGrantV4(grant);
 if(requestPath!==v4RequestPath||typeof expectedRunId!=='string'||
  !/^[1-9]\d*$/.test(expectedRunId)||typeof expectedCommit!=='string'||
  !SHA40.test(expectedCommit))reject();
 if(!run||typeof run!=='object'||Array.isArray(run)||String(run.id)!==expectedRunId||
  run.name!==WORKFLOW||run.event!=='workflow_dispatch'||
  run.head_branch!=='main'||run.head_sha!==expectedCommit||
  run.repository?.full_name!==REPO||run.actor?.login!==OWNER||
  run.status!=='in_progress'||run.conclusion!==null||
  run.run_attempt!==1)reject();
 if(!Array.isArray(approvals))reject();
 const related=approvals.filter(x=>Array.isArray(x?.environments)&&
  x.environments.some(e=>e?.name===ENVIRONMENT));
 if(related.length!==1||related[0].state!=='approved'||
  related[0].user?.login!==OWNER)reject();
 const env=related[0].environments.filter(e=>e?.name===ENVIRONMENT);
 if(env.length!==1||env[0].can_admins_bypass!==false)reject();
 return Object.freeze({approved:true,owner:OWNER,grantId:grant.grantId,
  reviewedRunId:expectedRunId,reviewedCommit:expectedCommit,
  productionAllowed:false,additionalSpend:0});
}
