import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createSignedApprovalLookup} from './signed-approval-entry.mjs';
test('operator CLI signs only a unique registered approval',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'alpha-sign-'));
 try {
 const {privateKey,publicKey}=generateKeyPairSync('ed25519');
 const key=join(dir,'key.pem'),registry=join(dir,'registry.json');
 const row={batch_id:'907',approval_commit:'a'.repeat(40)};
 await writeFile(key,privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
 await writeFile(registry,JSON.stringify([row]));
 const cli=fileURLToPath(new URL('./operator-sign-cli.mjs',import.meta.url));
 const run=id=>execFileSync(process.execPath,[cli,id,registry,key],{encoding:'utf8',stdio:['ignore','pipe','pipe']});
 const entry=JSON.parse(run('907'));
 const lookup=createSignedApprovalLookup({readEntry:async()=>entry,publicKey,repository:'AlphaActivities/aksarbenlocksmiths'});
 assert.equal(await lookup('907'),row.approval_commit);
 assert.throws(()=>run('908'));
 await writeFile(registry,JSON.stringify([row,row]));
 assert.throws(()=>run('907'));
 } finally {await rm(dir,{recursive:true,force:true});}
});

test('recorded disposable public key fingerprint and isolation',async()=>{
 const {readFile}=await import('node:fs/promises');
 const {createPublicKey,createHash,sign}=await import('node:crypto');
 const evidence=JSON.parse(await readFile(new URL('./evidence/disposable-signer-verification.json',import.meta.url),'utf8'));
 const publicKey=createPublicKey(evidence.publicKey);
 assert.equal(publicKey.asymmetricKeyType,'ed25519');
 assert.equal(createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex'),evidence.sha256Spki);
 assert.equal(evidence.liveAuthorization,false);
 const repository='AlphaActivities/aksarbenlocksmiths',batchId='000',commit='0'.repeat(40);
 const {privateKey}=generateKeyPairSync('ed25519');
 const signature=sign(null,Buffer.from(JSON.stringify(['alpha-v2-approval',1,repository,batchId,commit])),privateKey).toString('base64');
 const lookup=createSignedApprovalLookup({readEntry:async()=>({version:1,repository,batchId,commit,signature}),publicKey,repository});
 await assert.rejects(lookup(batchId),{message:'Invalid approval signature'});
});
