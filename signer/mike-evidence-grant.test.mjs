import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {verifyRequest} from './mike-evidence-grant.mjs';

test('signer request pins both exact candidate commits and refuses a wider grant', () => {
  const request = JSON.parse(readFileSync(new URL('../policies/mike-staging-evidence-v1.request.json', import.meta.url)));
  assert.doesNotThrow(() => verifyRequest(request));
  for (const mutate of [
    grant => {grant.productionAllowed = true;},
    grant => {grant.additionalSpendCents = 1;},
    grant => {grant.plans[1].before.predecessorAssignmentId = '8018';},
    grant => {grant.plans[0].browserRunId = 1;},
    grant => {grant.plans[1].candidateSha = 'a'.repeat(40);}
  ]) {
    const changed = structuredClone(request);
    mutate(changed);
    assert.throws(() => verifyRequest(changed));
  }
});
