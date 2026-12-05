import {verify} from 'node:crypto';

// Public registry transport is untrusted. Only an independently held signing
// key can authorize a batch. Pin the verification key in trusted configuration.
export function createSignedApprovalLookup({readEntry,publicKey,repository}) {
  if(typeof readEntry!=='function'||!publicKey||typeof repository!=='string')
    throw Error('Trusted registry configuration required');
  return async batchId=>{
    if(typeof batchId!=='string'||!/^[0-9]{3,12}$/.test(batchId)) throw Error('Invalid batch ID');
    const entry=await readEntry(batchId);
    if(!entry) return undefined;
    if(entry.batchId!==batchId||entry.repository!==repository||entry.version!==1||
       typeof entry.commit!=='string'||!/^[a-f0-9]{40}$/.test(entry.commit)||
       typeof entry.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(entry.signature))
      throw Error('Invalid signed approval entry');
    const payload=JSON.stringify(['alpha-v2-approval',1,repository,batchId,entry.commit]);
    if(!verify(null,Buffer.from(payload),publicKey,Buffer.from(entry.signature,'base64')))
      throw Error('Invalid approval signature');
    return entry.commit;
  };
}
