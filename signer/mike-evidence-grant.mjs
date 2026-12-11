import assert from 'node:assert/strict';
import {createHash, createPrivateKey, createPublicKey, randomUUID, sign, verify} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';

const input = 'policies/mike-staging-evidence-v1.request.json';
const output = 'mike-staging-evidence-v1.signed.json';
const fingerprint = '5bfdd281d8f1eefb0431ac10db3c0a27ffaaa991bf20853a0e62ecae179865aa';
const lifetime = 24 * 60 * 60 * 1000;
const expected = {
  kind: 'alpha-v2-mike-staging-evidence-v1', client: 'mike', repository: 'AlphaActivities/aksarbenlocksmiths',
  branch: 'preview/cloudflare', productionAllowed: false, customerDataAccess: false, additionalSpendCents: 0,
  plans: [
    {assignmentId: '8019', before: {commit: '5881856e33b53e849c36d0ba1b9c598ed49f4388',
      version: '299e989c-7101-4cc1-821a-489c1d0f9954'},
      candidateSha: 'd39a24009d420f00e1d9bc6b0715f4a326a32069', browserRunId: 48824302190},
    {assignmentId: '8020', before: {commit: 'd39a24009d420f00e1d9bc6b0715f4a326a32069',
      predecessorAssignmentId: '8019'}, candidateSha: '241564f990cfaf22e3fc618830895aa76114dc46', browserRunId: 48824302190}
  ]
};

export function verifyRequest(request) {
  assert.deepEqual(request, expected);
}

function verifyArtifact(artifact, ledger, now) {
  const spki = Buffer.from(artifact.publicKeySpki, 'base64');
  assert.equal(createHash('sha256').update(spki).digest('hex'), fingerprint);
  const key = createPublicKey({key: spki, type: 'spki', format: 'der'});
  const manifest = Buffer.from(artifact.manifest, 'base64');
  assert.ok(verify(null, manifest, key, Buffer.from(artifact.signature, 'base64')));
  const {grantId, validFrom, expiresAt, ...scope} = JSON.parse(manifest);
  verifyRequest(scope);
  assert.match(grantId, /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/);
  assert.ok(Number.isSafeInteger(validFrom) && Number.isSafeInteger(expiresAt));
  assert.ok(expiresAt - validFrom === lifetime && now >= validFrom && now < expiresAt);
  assert.ok(ledger.version === 1 && Array.isArray(ledger.revokedIds) &&
    ledger.revokedIds.every(id => typeof id === 'string') && !ledger.revokedIds.includes(grantId));
}

const mode = process.argv[2];
if (mode === 'sign' || mode === 'verify') {
  const request = JSON.parse(readFileSync(input, 'utf8'));
  verifyRequest(request);
  const ledger = JSON.parse(readFileSync('policies/revocations.json', 'utf8'));
  const now = Date.now();
  if (mode === 'sign') {
    const key = createPrivateKey(process.env.SIGNER_PRIVATE_KEY);
    delete process.env.SIGNER_PRIVATE_KEY;
    const spki = createPublicKey(key).export({type: 'spki', format: 'der'});
    assert.equal(createHash('sha256').update(spki).digest('hex'), fingerprint);
    const manifest = Buffer.from(JSON.stringify({...request, grantId: randomUUID(), validFrom: now, expiresAt: now + lifetime}));
    const artifact = {manifest: manifest.toString('base64'), signature: sign(null, manifest, key).toString('base64'),
      publicKeySpki: spki.toString('base64')};
    verifyArtifact(artifact, ledger, now);
    writeFileSync(output, JSON.stringify(artifact, null, 2) + '\n', {flag: 'wx', mode: 0o600});
  } else {
    verifyArtifact(JSON.parse(readFileSync(output, 'utf8')), ledger, now);
  }
}
