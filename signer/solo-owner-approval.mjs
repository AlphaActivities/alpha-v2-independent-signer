import {createHash,createPublicKey} from 'node:crypto';
import {assertOvernightGrantV3} from './overnight-grant-v3.mjs';

// Solo-owner authorization still requires the protected GitHub environment.
// The executor must never supply or manufacture the GitHub evidence.
const FINGERPRINT='5bfdd281d8f1eefb0431ac10db3c0a27ffaaa991bf20853a0e62ecae179865aa';
const SHA256=/^[0-9a-f]{64}$/;
const SHA40=/^[0-9a-f]{40}$/;
const fail=()=>{throw Error('Protected solo owner approval not independently verified')};
const exact=(value,fields)=>Boolean(value&&typeof value==='object'&&
 !Array.isArray(value)&&Object.keys(value).sort().join('|')===fields.slice().sort().join('|'));

// Pure evidence policy for review and isolated tests. Its caller must retrieve
// evidence from authenticated GitHub APIs. A payload or a fake object claiming
// source='github-actions-api' is NOT sufficient proof of owner approval.
export function assertSoloOwnerApprovalEvidence({grant,approval,evidence,expectedOwnerLogin}={}){
 assertOvernightGrantV3(grant);
 if(typeof expectedOwnerLogin!=='string'||!expectedOwnerLogin.trim()||
  !exact(approval,['version','kind','grantId','batchId','requestDigest',
   'requestCommit','approvedBy','approvalRunId','environment','environmentApproved',
   'productionAllowed','additionalSpend','approvedAt'])||
  !exact(evidence,['source','runId','actorLogin','headSha',
   'workflowName','environmentName','environmentReviewStatus',
   'environmentReviewer','conclusion','ref']))fail();
 if(approval.version!==1||approval.kind!=='solo-owner-protected-environment'||
  approval.grantId!==grant.grantId||approval.batchId!==grant.batchId||
  approval.environment!=='alpha-v2-signing'||approval.environmentApproved!==true||
  approval.productionAllowed!==false||approval.additionalSpend!==0||
  approval.approvedBy!==expectedOwnerLogin||
  typeof approval.approvalRunId!=='string'||!/^[1-9]\d*$/.test(approval.approvalRunId)||
  !SHA40.test(approval.requestCommit??'')||
  !SHA256.test(approval.requestDigest??''))fail();
 const approvedAt=Date.parse(approval.approvedAt??'');
 if(typeof approval.approvedAt!=='string'||
  !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(approval.approvedAt)||
  !Number.isFinite(approvedAt)||
  new Date(approvedAt).toISOString()!==approval.approvedAt||
  approvedAt<Date.parse(grant.issuedAt)||approvedAt>Date.parse(grant.expiresAt))fail();
 const requestDigest=createHash('sha256').update(JSON.stringify(grant)).digest('hex');
 if(approval.requestDigest!==requestDigest)fail();
 if(evidence.source!=='github-actions-api'||
  evidence.runId!==approval.approvalRunId||
  typeof evidence.actorLogin!=='string'||!evidence.actorLogin.trim()||
  evidence.environmentName!=='alpha-v2-signing'||
  evidence.environmentReviewStatus!=='approved'||
  evidence.environmentReviewer!==expectedOwnerLogin||
  evidence.workflowName!=='Protected overnight development authorization v3'||
  evidence.ref!=='refs/heads/main'||
  evidence.headSha!==approval.requestCommit||
  evidence.conclusion!=='success')fail();
 return Object.freeze({verified:true,grantId:grant.grantId,batchId:grant.batchId,
  approvalRunId:approval.approvalRunId,owner:expectedOwnerLogin,
  productionAllowed:false,additionalSpend:0});
}

// Enforces the historical protected Ed25519 key pin. This does not create a
// signature or authorize activation. A trusted caller must supply authenticated
// API evidence and a separately configured expectedOwnerLogin.
export function assertProtectedSoloOwnerApproval(args={}){
 const policy=assertSoloOwnerApprovalEvidence(args);
 if(!args.publicKey)fail();
 const key=typeof args.publicKey==='string'?createPublicKey(args.publicKey):args.publicKey;
 if(key.asymmetricKeyType!=='ed25519')fail();
 if(createHash('sha256').update(key.export({type:'spki',format:'der'}))
  .digest('hex')!==FINGERPRINT)fail();
 return policy;
}
