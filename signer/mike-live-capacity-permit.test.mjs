import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {makeLiveCapacityDecision,liveDecisionText,liveCapacityApprovalComment,verifyLiveCapacityApproval,liveCapacityManifest,verifyLiveCapacityPermit,composeV3DisposableFixture,constructVerifiedLiveCapacityPackage} from './mike-live-capacity-permit.mjs';
import {reviewedAclDigest} from './mike-live-capacity-acl-review.mjs';
const {publicKey,privateKey}=generateKeyPairSync('ed25519'),pub=publicKey.export({format:'der',type:'spki'});
const fp=createHash('sha256').update(pub).digest('hex'),now=Date.now(),opts={now,expectedFingerprint:fp};
const input={decision:liveDecisionText,permit_id:'a'.repeat(64),acl_digest:reviewedAclDigest};
const sourceCommit='b'.repeat(40),decision=makeLiveCapacityDecision(input,12345,sourceCommit),revocations={version:1,revokedIds:[]};
const envelope=(m)=>{const bytes=Buffer.from(JSON.stringify(m));return {manifest:bytes.toString('base64'),signature:sign(null,bytes,privateKey).toString('base64'),publicKeySpki:pub.toString('base64')};};
test('distinct v3 decision binds pinned ACL, nonce and precise install-only SQL',()=>{
 assert.equal(decision.activationAuthorized,false);assert.equal(decision.executionAuthorized,false);assert.equal(decision.aclDigest,reviewedAclDigest);
 assert.match(decision.packageSha256,/^[a-f0-9]{64}$/);assert.ok(decision.packageBytes>13933);
 assert.notEqual(decision.packageSha256,makeLiveCapacityDecision({...input,permit_id:'c'.repeat(64)},12345,sourceCommit).packageSha256);
 for(const v of [{...input,decision:'APPROVE DISPOSABLE MIKE CAPACITY PACKAGE REVIEW'},{...input,decision:'APPROVE EXACT MIKE 8019 STORAGE MIGRATION'},{...input,acl_digest:'f'.repeat(64)},{...input,permit_id:'bad'},{...input,activation:true}])assert.throws(()=>makeLiveCapacityDecision(v,12345,sourceCommit));
});
test('exact owner protected approval must bind canonical bytes',()=>{
 const yes={state:'approved',user:{id:208182325},environments:[{name:'alpha-v2-signing'}],comment:liveCapacityApprovalComment(decision)};
 verifyLiveCapacityApproval([yes],decision);
 for(const bad of [[],[{...yes,comment:'APPROVE'}],[{...yes,user:{id:1}}],[yes,yes],[{...yes,state:'rejected'}]])assert.throws(()=>verifyLiveCapacityApproval(bad,decision));
});
test('ephemeral v3 envelope rejects wrong authority, tamper, expiry, revocation and domain',()=>{
 const m=liveCapacityManifest(decision,now),a=envelope(m);assert.equal(verifyLiveCapacityPermit(decision,a,revocations,opts).migrationAuthorized,true);
 assert.throws(()=>verifyLiveCapacityPermit(decision,a,revocations,{now})); // never treat ephemeral key as trusted fingerprint
 for(const t of [now-1,now+86400000])assert.throws(()=>verifyLiveCapacityPermit(decision,a,revocations,{...opts,now:t}));
 for(const id of [decision.permitId,decision.standingApprovalId])assert.throws(()=>verifyLiveCapacityPermit(decision,a,{version:1,revokedIds:[id]},opts));
 for(const bad of [{...m,packageSha256:'f'.repeat(64)},{...m,kind:'alpha-v2-mike-dormant-capacity-package-review-v2'},{...m,kind:'alpha-v2-mike-storage-migration-permit-v1'},{...m,executionAuthorized:true},{...m,aclDigest:'f'.repeat(64)}])assert.throws(()=>verifyLiveCapacityPermit(decision,envelope(bad),revocations,opts));
});
test('fixture uses distinct target and carries pre/post ACL guard',()=>{
 const src=readFileSync(new URL('./fixtures/mike-capacity/mike-capacity-bootstrap.review.sql',import.meta.url));
 const p=composeV3DisposableFixture(src,'d'.repeat(64),'e'.repeat(64));
 assert.match(p.sql,/distinct-v3-live-layout-disposable-fixture/);assert.match(p.sql,/current_database\(\)<>'mike_capacity_fixture'/);assert.equal(p.sql.match(/exact live catalog ACL identity changed/g).length,2);assert.equal(p.sql.match(/^COMMIT;$/gm).length,1);assert.equal(p.executionAuthorized,false);
});
test('constructor refuses absent trusted signer pin without consulting any adapter',async()=>{
 let called=false;await assert.rejects(()=>constructVerifiedLiveCapacityPackage({api:async()=>{called=true;},hostAdapter:{},approvedSignerCommit:null}));assert.equal(called,false);
});
