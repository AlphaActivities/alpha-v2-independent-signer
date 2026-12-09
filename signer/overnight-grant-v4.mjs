import {createPrivateKey,sign} from 'node:crypto';

// Separate exact one-assignment reauthorization. Never replaces the original
// immutable 0800 v3 grant or changes its signature domain.
const SHA40=/^[a-f0-9]{40}$/,SHA64=/^[a-f0-9]{64}$/;
const ISO=/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;
const keys=(x,expected)=>x&&typeof x==='object'&&!Array.isArray(x)&&
 Object.keys(x).sort().join('|')===expected.slice().sort().join('|');
const reject=()=>{throw Error('Overnight v4 reauthorization outside protected scope')};
const source='94ec26a7f0536afd42c9a94df73162225de783b5';
const manifestDigest='78851cb53b64ae7093ffbac11a244028621caea358011f0b9e5f22992485e5b9';
const workerVersion='85c2897e-33e2-40ca-900c-b820b4cdaa9c';
export const v4RequestPath='policies/overnight/0800.reissue-1.request.json';
export const v4SignedPath='policies/overnight/0800.reissue-1.signed.json';

export function assertOvernightGrantV4(g) {
 if(!keys(g,['version','grantId','reapprovalOf','repository','client','batchId',
  'allowedPaths','allowedModes','maxTasks','firstAssignmentId','sourceRef',
  'sourceCommit','manifestDigest','issuedAt','expiresAt','window','verification','rules']))reject();
 if(g.version!==4||g.grantId!=='mike-overnight-0800-reissue-1'||
  g.reapprovalOf!=='mike-overnight-0800'||g.repository!=='AlphaActivities/aksarbenlocksmiths'||
  g.client!=='mike'||g.batchId!=='0800'||g.maxTasks!==1||
  g.firstAssignmentId!==8018||g.sourceRef!=='preview/cloudflare'||
  !SHA40.test(g.sourceCommit??'')||g.sourceCommit!==source||
  !SHA64.test(g.manifestDigest??'')||g.manifestDigest!==manifestDigest||
  !Array.isArray(g.allowedPaths)||g.allowedPaths.length!==1||
  g.allowedPaths[0]!=='src/admin/admin.css'||
  !Array.isArray(g.allowedModes)||g.allowedModes.length!==1||
  g.allowedModes[0]!=='approved-edits')reject();
 if(!keys(g.verification,['method','target','entrypoint','dataMode',
  'evidenceKind','sourceWorkerVersion'])||
  g.verification.method!=='private-worker-service-assets-v1'||
  g.verification.target!=='aksarben-admin-review'||
  g.verification.entrypoint!=='PrivateVisualAssets'||
  g.verification.dataMode!=='synthetic-queue'||
  g.verification.evidenceKind!=='alpha-v2-service-bound-staging-visual'||
  g.verification.sourceWorkerVersion!==workerVersion)reject();
 if(!keys(g.rules,['additionalSpend','productionAllowed','noLiveCustomerDataWrites',
  'stagingOnlyAfterTests','stopOnUnverifiedFailure','autonomousExecutionRequired'])||
  g.rules.additionalSpend!==0||g.rules.productionAllowed!==false||
  g.rules.noLiveCustomerDataWrites!==true||g.rules.stagingOnlyAfterTests!==true||
  g.rules.stopOnUnverifiedFailure!==true||g.rules.autonomousExecutionRequired!==true)reject();
 if(!keys(g.window,['startsAt','endsAt']))reject();
 const values=[g.issuedAt,g.expiresAt,g.window.startsAt,g.window.endsAt];
 if(values.some(x=>typeof x!=='string'||!ISO.test(x)||!Number.isFinite(Date.parse(x))||
  new Date(x).toISOString()!==x))reject();
 const [issued,expires,start,end]=values.map(Date.parse);
 if(expires<=issued||expires-issued>72*3600000||start<issued||end>expires||
  end<=start||end-start>16*3600000)reject();
 return true;
}
export function signOvernightGrantV4(g,key) {
 assertOvernightGrantV4(g);
 const k=key?.type==='private'?key:createPrivateKey(key);
 if(k.asymmetricKeyType!=='ed25519')reject();
 return {grant:g,signature:sign(null,
  Buffer.from(JSON.stringify(['alpha-v2-overnight',4,g])),k).toString('base64')};
}
