import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assertDevelopmentGrantRequest,signDevelopmentGrant} from './standing-development-grant.mjs';

const grant=JSON.parse(readFileSync(new URL('../policies/mike-private-visual-v2.request.json',import.meta.url)));
test('approved private visual grant is tightly bounded',()=>{
 assert.equal(assertDevelopmentGrantRequest(grant),true);
 assert.equal(grant.maxTasks,300);
 assert.equal(grant.rules.additionalSpend,0);
 assert.equal(grant.rules.productionAllowed,false);
 assert.deepEqual(grant.allowedPaths,['src/admin/main.tsx','src/admin/admin.css']);
});
test('Ed25519 standing signature binds the entire grant',()=>{
 const {privateKey,publicKey}=generateKeyPairSync('ed25519');
 const entry=signDevelopmentGrant(grant,privateKey);
 assert(verify(null,Buffer.from(JSON.stringify(['alpha-v2-standing-development',2,entry.grant])),
 publicKey,Buffer.from(entry.signature,'base64')));
 const changed=structuredClone(grant);changed.maxTasks=301;
 assert.equal(verify(null,Buffer.from(JSON.stringify(['alpha-v2-standing-development',2,changed])),
 publicKey,Buffer.from(entry.signature,'base64')),false);
});
for(const [name,mutate] of Object.entries({
 moreTasks:g=>g.maxTasks=301,
 newFile:g=>g.allowedPaths.push('netlify/functions/crm.mjs'),
 production:g=>g.rules.productionAllowed=true,
 spending:g=>g.rules.additionalSpend=1,
 badClient:g=>g.client='juan',
 unbounded:g=>g.allowedModes.push('shell'),
 silentTimeExtension:g=>g.expiresAt='2030-01-01T00:00:00.000Z',
 extraKey:g=>g.allowProduction=true
}))test('reject unapproved signing grant mutation '+name,()=>{
 const x=structuredClone(grant);mutate(x);
 assert.throws(()=>assertDevelopmentGrantRequest(x),/bounds/);
});
