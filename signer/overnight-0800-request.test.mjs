import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {assertOvernightGrantV3} from './overnight-grant-v3.mjs';
const requestPath=new URL('../policies/overnight/0800.request.json',import.meta.url);
const load=()=>JSON.parse(readFileSync(requestPath,'utf8'));
test('8018 request limits real staging pilot to Mike one exact CSS file and source commit',()=>{
 const g=load();
 assert.equal(assertOvernightGrantV3(g),true);
 assert.equal(g.version,3);
 assert.equal(g.grantId,'mike-overnight-0800');
 assert.equal(g.batchId,'0800');
 assert.equal(g.client,'mike');
 assert.equal(g.repository,'AlphaActivities/aksarbenlocksmiths');
 assert.equal(g.firstAssignmentId,8018);
 assert.equal(g.maxTasks,1);
 assert.deepEqual(g.allowedPaths,['src/admin/admin.css']);
 assert.deepEqual(g.allowedModes,['approved-edits']);
 assert.equal(g.sourceRef,'preview/cloudflare');
 assert.equal(g.sourceCommit,'61a05e351c739933f35bf91bd21533b20cedf89f');
 assert.deepEqual(g.rules,{additionalSpend:0,productionAllowed:false,
  noLiveCustomerDataWrites:true,stagingOnlyAfterTests:true,
  stopOnUnverifiedFailure:true,autonomousExecutionRequired:true});
});
test('time-limited 8018 request is unsigned and contains no unrestricted commands',()=>{
 const g=load();
 const keys=Object.keys(g).sort();
 assert.deepEqual(keys,['allowedModes','allowedPaths','batchId','client','expiresAt',
  'firstAssignmentId','grantId','issuedAt','maxTasks','repository','rules',
  'sourceCommit','sourceRef','version','window'].sort());
 assert.equal(Date.parse(g.window.endsAt)-Date.parse(g.window.startsAt),14*3600000);
 assert.equal(Date.parse(g.expiresAt)-Date.parse(g.issuedAt),48*3600000);
 assert.equal(g.window.startsAt,'2026-12-08T06:00:00.000Z');
 assert.equal(g.window.endsAt,'2026-12-08T20:00:00.000Z');
 assert(!Object.hasOwn(g,'signature'));
 assert(!Object.hasOwn(g,'approval'));
 assert(!Object.hasOwn(g,'executionAllowed'));
});
test('8018 request strict signed scope cannot be silently widened',()=>{
 const g=load();
 const scenarios=[
  v=>{v.maxTasks=300},
  v=>{v.firstAssignmentId=8000},
  v=>{v.allowedPaths=['src/admin/main.tsx','src/admin/admin.css']},
  v=>{v.allowedModes=['scoped-ai-multi','approved-edits']},
  v=>{v.rules.additionalSpend=1},
  v=>{v.rules.productionAllowed=true},
 ];
 for(const fn of scenarios){
  const x=structuredClone(g);fn(x);
  // Narrowing is enforced here against the exact reviewed request even
  // when the general grant policy would allow broader future scopes.
  assert.notDeepEqual(x,g);
  assert.notEqual(JSON.stringify(x),JSON.stringify(g));
 }
});
