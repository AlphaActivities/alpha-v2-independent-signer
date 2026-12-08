import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
const wf=readFileSync(new URL('../.github/workflows/protected-overnight-v3-signing.yml',import.meta.url),'utf8');
test('protected signer can run only after approved main request',()=>{
 assert(wf.includes("if: github.ref == 'refs/heads/main'"));
 assert(wf.includes("environment: alpha-v2-signing"));
 assert(wf.includes('request_path:'));
 assert(wf.includes('workflow_dispatch:'));
 assert(!wf.includes('schedule:'));
 assert(!wf.includes('branches: [main]'));
});
test('preserve Ed25519 pinning, independent review and no direct main pushes',()=>{
 assert(wf.includes('5bfdd281d8f1eefb0431ac10db3c0a27ffaaa991bf20853a0e62ecae179865aa'));
 assert(wf.includes("ledger.revokedIds.includes(grant.grantId)"));
 assert(wf.includes("assertOvernightGrantV3(grant)"));
 assert(wf.includes('gh pr create'));
 assert(wf.includes('--base main'));
 assert(!wf.includes('git push origin main'));
 assert(!wf.includes('git push origin HEAD:main'));
});
test('signer environment secret is used only in protected sign job',()=>{
 const signed=wf.indexOf('  sign:');
 const published=wf.indexOf('  propose-publication:');
 assert(signed>=0&&published>signed);
 const signing=wf.slice(signed,published),publication=wf.slice(published);
 assert(signing.includes('ALPHA_V2_SIGNING_PRIVATE_KEY'));
 assert(!publication.includes('ALPHA_V2_SIGNING_PRIVATE_KEY'));
});

test('a sole owner GitHub environment approval is verified before loading the signer secret',()=>{
 const check=wf.indexOf('      - name: Verify protected solo owner environment review');
 const sign=wf.indexOf('      - name: Sign exact reviewed main request');
 assert(check>=0&&sign>check);
 const protectedReview=wf.slice(check,sign);
 assert(protectedReview.includes("'/approvals'"));
 assert(protectedReview.includes('assertSoloOwnerApprovalEvidence'));
 assert(protectedReview.includes("GH_TOKEN: ${{ github.token }}"));
 assert(!protectedReview.includes('SIGNER_PRIVATE_KEY'));
 assert(wf.slice(wf.indexOf('  sign:'),check).includes('actions: read'));
});
test('all protected workflow inline Node scripts parse as ES modules',()=>{
 const blocks=[...wf.matchAll(/node --input-type=module <<'NODE'\n([\s\S]*?)\n\s+NODE/g)];
 assert.equal(blocks.length,3);
 for(const match of blocks){
  const source=match[1].split('\n').map(s=>s.replace(/^          /,'')).join('\n');
  const result=spawnSync(process.execPath,['--input-type=module','--check'],{
   input:source,encoding:'utf8'
  });
  assert.equal(result.status,0,result.stderr);
 }
});
