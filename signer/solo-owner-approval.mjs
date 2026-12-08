import {createHash,createPublicKey,verify} from 'node:crypto';
import {assertOvernightGrantV3} from './overnight-grant-v3.mjs';

const SHA256=/^[0-9a-f]{64}$/;
const SHA40=/^[0-9a-f]{40}$/;
const BATCH=/^0[89]\d{2}$/;
const FINGERPRINT='5bfdd281d8f1eefb0431ac10db3c0a27ffaaa991bf20853a0e62ecae179865aa';
const reject=()=>{throw Error('Solo owner authorization evidence unavailable or mismatched')};
const exact=(obj,expected)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&
 Object.keys(obj).sort().join('|')===expected.slice().sort().join('|');

// The authorization is an external GitHub protected-environment event, not a
// self-asserted checkbox, a request JSON flag, or proof from the executor.
export function assertProtectedSoloOwnerApproval({grant,approval,evidence,publicKey}={}){
 assertOvernightGrantV3(grant);
 if(!exact(approval,['version','kind','grantId','batchId','requestDigest',
  'requestCommit','approvedBy','approvalRunId','environment','environmentApproved',
  'productionAllowed','additionalSpend','approvedAt']))reject();
 if(approval.version!==1||approval.kind!=='solo-owner-protected-environment'||
  approval.grantId!==grant.grantId||approval.batchId!==grant.batchId||
  approval.environment!=='alpha-v2-signing'||approval.environmentApproved!==true||
  approval.productionAllowed!==false||approval.additionalSpend!==0||
  typeof approval.approvedBy!=='string'||!approval.approvedBy.trim()||
  typeof approval.approvalRunId!=='string'||!/^[1-9]\d*$/.test(approval.approvalRunId)||
  !SHA40.test(approval.requestCommit??'')||
  !SHA256.test(approval.requestDigest??'')||
  !Number.isFinite(Date.parse(approval.approvedAt??'')))reject();
 const calculated=createHash('sha256').update(JSON.stringify(grant)).digest('hex');
 if(calculated!==approval.requestDigest)reject();
 // Only a trusted GitHub API inspector may supply evidence. Never trust
 // request bodies, owner-supplied JSON or the bot for this value.
 if(!exact(evidence,['source','runId','actorLogin','headSha',
  'workflowName','environmentName','environmentReviewStatus',
  'environmentReviewer','conclusion','ref']))reject();
 if(evidence.source!=='github-actions-api'||
  evidence.runId!==approval.approvalRunId||
  evidence.actorLogin!==approval.approvedBy||
  evidence.environmentName!=='alpha-v2-signing'||
  evidence.environmentReviewStatus!=='approved'||
  evidence.environmentReviewer!==approval.approvedBy||
  evidence.workflowName!=='Protected overnight development authorization v3'||
  evidence.ref!=='refs/heads/main'||
  evidence.headSha!==approval.requestCommit||
  evidence.conclusion!=='success')reject();
 if(!publicKey)reject();
 const key=typeof publicKey==='string'?createPublicKey(publicKey):publicKey;
 if(key.asymmetricKeyType!=='ed25519')reject();
 const fingerprint=createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');
 if(fingerprint!==FINGERPRINT)reject();
 return Object.freeze({verified:true,grantId:grant.grantId,
  batchId:grant.batchId,approvalRunId:approval.approvalRunId,
  owner:approval.approvedBy,productionAllowed:false,additionalSpend:0});
}
