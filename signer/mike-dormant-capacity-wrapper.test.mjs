import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {composeDisposableMigration,originalSha256,wrapperSha256} from './mike-dormant-capacity-wrapper.mjs';
const source=readFileSync(new URL('./fixtures/mike-capacity/mike-capacity-bootstrap.review.sql',import.meta.url));
test('package is deterministic and only permits disposable fixture',()=>{
 const id='a'.repeat(64),p=composeDisposableMigration(source,id);
 assert.deepEqual(p,composeDisposableMigration(source,id));assert.equal(p.liveExecutionAuthorized,false);assert.equal(p.originalSha256,originalSha256);assert.equal(p.wrapperSha256,wrapperSha256);
 assert.match(p.sql,/current_database\(\)<>'mike_capacity_fixture'/);assert.match(p.sql,/current_user<>'mike_fixture_migrator'/);assert.match(p.sql,/installation_receipt/);
 assert.equal(p.sql.match(/^COMMIT;$/gm).length,1);assert.equal(p.sql.trimEnd().endsWith('COMMIT;'),true);
 assert.notEqual(p.sqlSha256,composeDisposableMigration(source,'b'.repeat(64)).sqlSha256);
});
test('source drift and injection rejected',()=>{
 for(const v of [Buffer.concat([source,Buffer.from(' ')]),source.subarray(1),source.toString()])assert.throws(()=>composeDisposableMigration(v,'a'.repeat(64)));
 for(const v of [null,'a'.repeat(63),"' OR true --"])assert.throws(()=>composeDisposableMigration(source,v));
});
