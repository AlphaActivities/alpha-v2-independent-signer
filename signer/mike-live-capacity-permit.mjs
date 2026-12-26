// Source-only distinct v3 live installation permit. No apply or signing entrypoint.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {target,catalogSql as reviewCatalogSql,liveWrapperSha256,capacityV3GuardText} from './mike-dormant-capacity-live-review.mjs';
import {originalSha256,originalBytes} from './mike-dormant-capacity-wrapper.mjs';
import {makeCapacityDecision,verifyCapacitySource} from './mike-dormant-capacity-install.mjs';
import {liveAclSql as aclCatalogSql,reviewedAclDigest as expectedAclSha256} from './mike-live-capacity-acl-review.mjs';
import {verifyPublishedLiveCapacityPermit} from './mike-live-capacity-published-review.mjs';
const sha=x=>createHash('sha256').update(x).digest('hex');
const h40=/^[a-f0-9]{40}$/,h64=/^[a-f0-9]{64}$/;
const positive=x=>Number.isSafeInteger(x)&&x>0;
const fingerprint='5bfdd281d8f1eefb0431ac10db3c0a27ffaaa991bf20853a0e62ecae179865aa';
const standingApprovalId='eeefd4656da83c3fba784465d604e4f58743e97ad5141e7b5ed54716cface3fa';
const reviewedCommit='9b87c7b40369f6b2fd7b01492cf92edf9042ff8d',reviewBase='cf6d77ffa62cea5a417f8cbf82d6b7dc94480590';
const reviewTemplateSha256='49ad27d728a6d9338f31a5d43bd2527f5c39edc987b00cfd54ff969c4194d1a5';
export const liveDecisionText='APPROVE EXACT LIVE MIKE CAPACITY INSTALLATION V3';
const mode='alpha-dev-live-capacity-install-v3';
const source=()=>readFileSync(new URL('./fixtures/mike-capacity/mike-capacity-bootstrap.review.sql',import.meta.url));
const keys=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k.slice().sort().join(',');
const fail=m=>{throw Error(m);};
const b64=x=>{if(typeof x!=='string'||!x.length||x.length>200000)fail('Invalid envelope bytes');const b=Buffer.from(x,'base64');if(b.toString('base64')!==x)fail('Noncanonical bytes');return b;};
function marker(s,a,b){if(s.split(a).length!==2)fail('Exact source marker not unique');return s.replace(a,()=>b);}
function aclGuard(aclDigest,query=aclCatalogSql){
 if(!h64.test(aclDigest??''))fail('Exact ACL digest required');
 return `DO $$ BEGIN
 IF (SELECT acl_digest FROM (${query}) acl_live) IS DISTINCT FROM '${aclDigest}' THEN RAISE EXCEPTION 'exact live catalog ACL identity changed'; END IF;
END $$;\n`;
}
const catalogSql=marker(reviewCatalogSql,"('storage.buckets')) v(rel)","('storage.buckets'),('engine_v2.mike_evidence_storage_identities')) v(rel)");
const withIdentityLock=before=>marker(before,'storage.objects, storage.buckets IN SHARE MODE;','storage.objects, storage.buckets, engine_v2.mike_evidence_storage_identities IN SHARE MODE;');
const v3Before=withIdentityLock(capacityV3GuardText.before);
const v3FixtureBefore=withIdentityLock(capacityV3GuardText.fixtureBefore);
const v3Receipt=capacityV3GuardText.receipt.replaceAll('disposable-fixture-only',mode);
export const liveCapacityV3WrapperSha256=sha(JSON.stringify({version:3,target,mode,catalogSql,aclCatalogSql,before:v3Before,aclGuardTemplate:aclGuard('0'.repeat(64)),receipt:v3Receipt,after:capacityV3GuardText.after}));
function compileExact(original,permitId,aclDigest,beforeGuard,receiptGuard,wrapperDigest){
 if(!Buffer.isBuffer(original)||original.length!==originalBytes||sha(original)!==originalSha256||!h64.test(permitId??'')||!h64.test(aclDigest??''))fail('Exact source or distinct permit/ACL mismatch');
 let sql=original.toString('utf8');
 const before=beforeGuard+'\n'+aclGuard(aclDigest);
 const receipt=receiptGuard.replace('__PERMIT__',permitId).replace('__SOURCE__',originalSha256).replace('__WRAPPER__',wrapperDigest);
 const a='SELECT pg_advisory_xact_lock(1840098019, 36);\n',b="RESET ROLE;\n-- Revoke only our temporary grant, not the bootstrap superuser's ADMIN-only grant.\n";
 sql=marker(sql,a,a+before);sql=marker(sql,b,b+receipt);
 if(!sql.endsWith('COMMIT;\n'))fail('Exact terminal commit required');
 sql=sql.slice(0,-8)+capacityV3GuardText.after+'\n'+aclGuard(aclDigest)+'COMMIT;\n';
 return sql;
}
function buildExact(original,permitId,aclDigest){
 if(aclDigest!==expectedAclSha256)fail('ACL digest differs from reviewed live source');
 return compileExact(original,permitId,aclDigest,v3Before,v3Receipt,liveCapacityV3WrapperSha256);
}
export function composeV3DisposableFixture(original,syntheticPermitId,fixtureAclDigest){
 const target='distinct-v3-live-layout-disposable-fixture';
 const receipt=capacityV3GuardText.receipt.replaceAll('disposable-fixture-only',target);
 const digest=sha(JSON.stringify({version:3,target,before:v3FixtureBefore,receipt,aclCatalogSql,after:capacityV3GuardText.after}));
 const sql=compileExact(original,syntheticPermitId,fixtureAclDigest,v3FixtureBefore,receipt,digest);
 return Object.freeze({target,sql,wrapperSha256:digest,executionAuthorized:false});
}
export function makeLiveCapacityDecision(inputs,runId,sourceCommit){
 if(!keys(inputs,['decision','permit_id','acl_digest'])||inputs.decision!==liveDecisionText||!positive(runId)||!h40.test(sourceCommit??'')||!h64.test(inputs.permit_id??'')||inputs.acl_digest!==expectedAclSha256)fail('Distinct exact live install decision required');
 const sql=buildExact(source(),inputs.permit_id,inputs.acl_digest);
 return Object.freeze({kind:'alpha-v2-mike-live-capacity-install-v3',ownerId:208182325,repository:'AlphaActivities/aksarbenlocksmiths',scope:'mike-private-staging',projectRef:target.projectRef,organizationId:target.organizationId,databaseHost:target.host,assignmentId:'8019',reviewedCommit,reviewPr:37,reviewBase,sqlSha256:originalSha256,sqlBytes:originalBytes,reviewTemplateSha256,reviewWrapperSha256:liveWrapperSha256,wrapperSha256:liveCapacityV3WrapperSha256,aclDigest:inputs.acl_digest,packageSha256:sha(sql),packageBytes:Buffer.byteLength(sql),permitId:inputs.permit_id,standingApprovalId,protectedApprovalRunId:runId,signerSourceCommit:sourceCommit,schema:'engine_v2_mike_capacity',roles:Object.freeze(['mike_capacity_owner_review','mike_capacity_telemetry_review','mike_capacity_reservation_review','mike_capacity_accounting_review']),operation:'install-exact-disabled-capacity-schema-with-one-time-receipt',productionAllowed:false,customerDataAccess:false,additionalSpendCents:0,activationAuthorized:false,executionAuthorized:false,providerQuotaVerified:false,loginCredentialsAuthorized:false});
}
function canonical(d){
 const e=makeLiveCapacityDecision({decision:liveDecisionText,permit_id:d?.permitId,acl_digest:d?.aclDigest},d?.protectedApprovalRunId,d?.signerSourceCommit);
 if(JSON.stringify(d)!==JSON.stringify(e))fail('Noncanonical live install decision');return e;
}
export function liveCapacityApprovalComment(d){return 'APPROVE EXACT LIVE MIKE CAPACITY INSTALLATION V3 '+sha(JSON.stringify(canonical(d)));}
export function verifyLiveCapacityApproval(history,d){
 if(!Array.isArray(history))fail('Approval history unavailable');
 const h=history.filter(x=>x?.environments?.some(e=>e.name==='alpha-v2-signing'));
 if(h.length!==1||h[0].state!=='approved'||h[0].user?.id!==208182325||h[0].comment!==liveCapacityApprovalComment(d))fail('Exact distinct protected owner approval required');
}
export async function verifyLiveCapacitySource(d,api){
 canonical(d);
 // Reuse the prior exact source + machine CI verifier, not any old fixture or storage authority.
 return verifyCapacitySource(makeCapacityDecision({decision:'APPROVE DISPOSABLE MIKE CAPACITY PACKAGE REVIEW'},d.protectedApprovalRunId,d.signerSourceCommit),api);
}
export function liveCapacityManifest(d,issuedAt){
 canonical(d);if(!positive(issuedAt)||!positive(issuedAt+86400000))fail('Invalid permit time');
 return Object.freeze({...d,issuedAt,expiresAt:issuedAt+86400000,migrationAuthorized:true,singleApplication:true});
}
export function verifyLiveCapacityPermit(d,artifact,revocations,{now=Date.now(),expectedFingerprint=fingerprint}={}){
 canonical(d);if(!keys(artifact,['manifest','signature','publicKeySpki']))fail('Invalid envelope');
 const bytes=b64(artifact.manifest),sig=b64(artifact.signature),spki=b64(artifact.publicKeySpki),pub=createPublicKey({key:spki,type:'spki',format:'der'});
 if(pub.asymmetricKeyType!=='ed25519'||sha(spki)!==expectedFingerprint||sig.length!==64||!verify(null,bytes,pub,sig))fail('Invalid permit signature');
 const m=JSON.parse(bytes),expected=liveCapacityManifest(d,m.issuedAt);
 if(!bytes.equals(Buffer.from(JSON.stringify(expected)))||!positive(now)||now<m.issuedAt||now>=m.expiresAt)fail('Permit scope or freshness mismatch');
 if(revocations?.version!==1||!Array.isArray(revocations.revokedIds)||revocations.revokedIds.some(x=>typeof x!=='string'||!h64.test(x))||revocations.revokedIds.includes(m.permitId)||revocations.revokedIds.includes(standingApprovalId))fail('Permit or standing policy revoked or ledger unavailable');
 return expected;
}
const expectedCatalog=Object.freeze({currentUser:'postgres',sessionUser:'postgres',database:'postgres',major:'17',canCreateRoles:true,isSuperuser:false,canCreate:true,lockPrivileges:true,priorMigrationCount:'1',capacitySchemaCount:'0',capacityRoleCount:'0',registrationCount:'1',matchingRegistration:'1',completionCount:'0',objectCount:'6',matchingOriginal:'1',privateBucketCount:'1',policyCount:'7'});
function project(p){if(!p||p.id!==target.projectRef||p.ref!==target.projectRef||p.organization_id!==target.organizationId||p.database?.host!==target.host||p.status!=='ACTIVE_HEALTHY')fail('Exact linked Alpha Dev target required');}
function requireCatalog(rows){
 if(!Array.isArray(rows)||rows.length!==1||!keys(rows[0],['observation'])||!keys(rows[0].observation,Object.keys(expectedCatalog))||Object.entries(expectedCatalog).some(([k,v])=>rows[0].observation[k]!==v))fail('Exact fresh catalog prerequisite failed');
}
export async function constructVerifiedLiveCapacityPackage({api,hostAdapter,approvedSignerCommit}){
 // Both dependencies are installed by trusted host, never taken from a client request.
 // Caller cannot inject a verifier/approval boolean or override the fingerprint.
 if(!h40.test(approvedSignerCommit??''))fail('Trusted reviewed signer source pin required');
 const started=Date.now();
 const {decision,artifact,revocations}=await verifyPublishedLiveCapacityPermit({api,now:started,approvedSignerCommit});
 if(decision.signerSourceCommit!==approvedSignerCommit)fail('Signer source pin differs');
 verifyLiveCapacityPermit(decision,artifact,revocations,{now:started});
 const selector=Object.freeze({projectRef:target.projectRef});
 project(await hostAdapter.getProject(selector));
 requireCatalog(await hostAdapter.readOnlyCatalog(Object.freeze({...selector,query:catalogSql})));
 const acl=await hostAdapter.readOnlyCatalog(Object.freeze({...selector,query:aclCatalogSql}));
 if(!Array.isArray(acl)||acl.length!==1||!keys(acl[0],['acl_digest'])||acl[0].acl_digest!==decision.aclDigest)fail('Exact catalog ACL fingerprint changed');
 project(await hostAdapter.getProject(selector));
 // Recheck publication and revocations again immediately after provider readback; drift denies.
 const again=await verifyPublishedLiveCapacityPermit({api,now:Date.now(),approvedSignerCommit});
 if(JSON.stringify(again.decision)!==JSON.stringify(decision)||JSON.stringify(again.artifact)!==JSON.stringify(artifact))fail('Published permit drift');
 const ended=Date.now();if(ended<started||ended-started>60_000)fail('Stale live plan');
 const permit=verifyLiveCapacityPermit(again.decision,again.artifact,again.revocations,{now:ended});
 const sql=buildExact(source(),permit.permitId,permit.aclDigest);
 if(sha(sql)!==permit.packageSha256||Buffer.byteLength(sql)!==permit.packageBytes)fail('Exact live package mismatched signed digest');
 return Object.freeze({kind:'verified-review-only-live-capacity-package-v3',target,permitId:permit.permitId,packageSha256:permit.packageSha256,sql,verifiedAt:ended,permitExpiresAt:permit.expiresAt,migrationAuthorizedByPermit:true,autoApplyAuthorized:false,executionAuthorized:false,activationAuthorized:false});
}
