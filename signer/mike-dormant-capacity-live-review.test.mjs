import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {constructLiveReviewPlan,composeLiveLayoutFixture,target,catalogSql,liveWrapperSha256} from './mike-dormant-capacity-live-review.mjs';
const source=readFileSync(new URL('./fixtures/mike-capacity/mike-capacity-bootstrap.review.sql',import.meta.url));
const project={id:target.projectRef,ref:target.projectRef,organization_id:target.organizationId,status:'ACTIVE_HEALTHY',database:{host:target.host}};
const observation={currentUser:'postgres',sessionUser:'postgres',database:'postgres',major:'17',canCreateRoles:true,isSuperuser:false,canCreate:true,lockPrivileges:true,priorMigrationCount:'1',capacitySchemaCount:'0',capacityRoleCount:'0',registrationCount:'1',matchingRegistration:'1',completionCount:'0',objectCount:'6',matchingOriginal:'1',privateBucketCount:'1',policyCount:'7'};
function adapter(p=project,o=observation){return {getProject:async s=>{assert.deepEqual(s,{projectRef:target.projectRef});return p;},readOnlyCatalog:async s=>{assert.deepEqual(s,{projectRef:target.projectRef,query:catalogSql});return [{observation:o}];}};}
test('live review binds exact linked target, reads exact catalog, and never emits executable authorization',async()=>{
 const p=await constructLiveReviewPlan(source,adapter());
 assert.equal(p.migrationAuthorized,false);assert.equal(p.signingAuthorized,false);assert.equal(p.executionAuthorized,false);
 assert.equal(p.liveWrapperSha256,liveWrapperSha256);assert.match(p.sql,/LIVE TEMPLATE ONLY/);assert.match(p.sql,/__DISTINCT_FUTURE_LIVE_PERMIT__/);
 assert.equal(p.sql.match(/^COMMIT;$/gm).length,1);
 const fixture=composeLiveLayoutFixture(source,'a'.repeat(64));assert.match(fixture.sql,/current_database\(\)<>'mike_capacity_fixture'/);assert.doesNotMatch(fixture.sql,/LIVE TEMPLATE ONLY/);assert.notEqual(fixture.wrapperSha256,p.liveWrapperSha256);
 for(const f of [{ref:'wrong'},{organization_id:'wrong'},{database:{host:'wrong'}},{status:'PAUSED'}])await assert.rejects(()=>constructLiveReviewPlan(source,adapter({...project,...f})));
});
test('missing prior migration, changed evidence or manifest, replay and untrusted catalog fields fail closed',async()=>{
 for(const f of [{priorMigrationCount:'0'},{matchingRegistration:'0'},{matchingOriginal:'0'},{completionCount:'1'},{capacitySchemaCount:'1'},{capacityRoleCount:'4'},{lockPrivileges:false},{currentUser:'supabase_read_only_user'},{extra:true}])await assert.rejects(()=>constructLiveReviewPlan(source,adapter(project,{...observation,...f})));
 await assert.rejects(()=>constructLiveReviewPlan(Buffer.concat([source,Buffer.from(' ')]),adapter()));
});
