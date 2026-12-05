import {readFile} from 'node:fs/promises';
import {createRegisteredApprovalSigner} from './operator-sign-registered.mjs';

// Run only on an independent operator host. Registry snapshot must be
// obtained directly from the trusted database, not candidate input.
const [batchId,registryPath,keyPath]=process.argv.slice(2);
if(!batchId||!registryPath||!keyPath||process.argv.length!==5) throw Error('Expected batch ID, trusted registry snapshot path and private key path');
const registry=JSON.parse(await readFile(registryPath,'utf8'));
if(!Array.isArray(registry)) throw Error('Invalid registry snapshot');
const signer=createRegisteredApprovalSigner({
 readRegisteredCommit:async id=>{
  const rows=registry.filter(row=>row.batch_id===id);
  if(rows.length!==1) throw Error('Expected exactly one registered approval');
  return rows[0].approval_commit;
 },
 readPrivateKey:()=>readFile(keyPath)
});
process.stdout.write(JSON.stringify(await signer(batchId))+'\n');
