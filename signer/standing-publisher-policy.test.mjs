import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const workflow=readFileSync(new URL('../.github/workflows/protected-standing-development-signing.yml',import.meta.url),'utf8');

test('the sign job still requires the existing protected owner environment',()=>{
 assert.match(workflow,/environment:\s*alpha-v2-signing/);
 assert.match(workflow,/secrets\.ALPHA_V2_SIGNING_PRIVATE_KEY/);
 assert.match(workflow,/5bfdd281d8f1eefb0431ac10db3c0a27ffaaa991bf20853a0e62ecae179865aa/);
});
test('publication never writes directly to protected main',()=>{
 assert.doesNotMatch(workflow,/git push\s+origin\s+HEAD:main/);
 assert.match(workflow,/git push origin "HEAD:refs\/heads\/\$branch"/);
 assert.match(workflow,/gh pr create --repo "\$GITHUB_REPOSITORY" --base main --head "\$branch"/);
 assert.match(workflow,/pull-requests: write/);
});
test('review branch is unique per signer run',()=>{
 assert.match(workflow,/review\/standing-grant-v2-\$\{GITHUB_RUN_ID\}/);
 assert.match(workflow,/git switch -c "\$branch"/);
});
test('repeat protected signing with identical grant is a no-op',()=>{
 assert.match(workflow,/if git diff --cached --quiet; then/);
 assert.match(workflow,/Signed grant already published with identical contents/);
});
test('publication rechecks signature and revocation before any git write',()=>{
 const sig=workflow.indexOf("Verify the independent protected signature before publication");
 const git=workflow.indexOf("Publish signed grant only by protected pull request");
 assert(sig>0 && git>sig);
 assert.match(workflow,/ledger\.revokedIds\.includes\(entry\.grant\.grantId\)/);
 assert.match(workflow,/Standing signature invalid/);
});
test('workflow maintenance alone cannot force a new protected signing event',()=>{
 const trigger=workflow.slice(workflow.indexOf('on:'),workflow.indexOf('permissions:'));
 assert.doesNotMatch(trigger,/\.github\/workflows\/protected-standing-development-signing\.yml/);
 assert.match(trigger,/workflow_dispatch:/);
});
