import {createPrivateKey,sign} from 'node:crypto';

// Operator-side only. Never import into the Worker or browser acceptance.
export function signApprovalEntry({repository,batchId,commit},privateKey) {
  if(repository!=='AlphaActivities/aksarbenlocksmiths'||typeof batchId!=='string'||!/^[0-9]{3,12}$/.test(batchId)||typeof commit!=='string'||!/^[a-f0-9]{40}$/.test(commit)) throw Error('Invalid approval identity');
  const key=privateKey?.type==='private'?privateKey:createPrivateKey(privateKey);
  if(key.asymmetricKeyType!=='ed25519') throw Error('Ed25519 signing key required');
  const version=1;
  const signature=sign(null,Buffer.from(JSON.stringify(['alpha-v2-approval',version,repository,batchId,commit])),key).toString('base64');
  return {version,repository,batchId,commit,signature};
}
