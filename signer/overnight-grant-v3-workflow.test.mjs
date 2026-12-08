import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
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
