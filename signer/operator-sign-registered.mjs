import {signApprovalEntry} from './approval-signing.mjs';

// Operator-only service boundary. Storage and registry access are injected
// by the independently authorized host, never by the autonomous executor.
export function createRegisteredApprovalSigner({readRegisteredCommit,readPrivateKey}) {
  if(typeof readRegisteredCommit!=='function'||typeof readPrivateKey!=='function') throw Error('Operator signing ports required');
  return async batchId=>{
    if(typeof batchId!=='string'||!/^[0-9]{3,12}$/.test(batchId)) throw Error('Invalid batch ID');
    const commit=await readRegisteredCommit(batchId);
    if(typeof commit!=='string'||!/^[a-f0-9]{40}$/.test(commit)) throw Error('Batch approval is not registered');
    return signApprovalEntry({repository:'AlphaActivities/aksarbenlocksmiths',batchId,commit},await readPrivateKey());
  };
}
