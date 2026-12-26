// Review-only independent readback of a published LIVE installation permit.
// api and approvedSignerCommit are trusted host configuration, never request input.
// No signing key, database executor, provider upgrade or live mutation.
import {createHash} from 'node:crypto';
import {makeDecision as oldReadDecision,verifyPrerequisites as verifyStandingRead} from './mike-storage-migration-permit.mjs';
import {makeLiveCapacityDecision,verifyLiveCapacityPermit,verifyLiveCapacitySource,liveCapacityApprovalComment} from './mike-live-capacity-permit.mjs';
import {reviewedAclDigest} from './mike-live-capacity-acl-review.mjs';
const signer='AlphaActivities/alpha-v2-independent-signer',owner=208182325;
const path='policies/mike-live-capacity-install-v3.signed.json';
const workflow='.github/workflows/protected-mike-dormant-capacity-install.yml';
const decisionText='APPROVE EXACT LIVE MIKE CAPACITY INSTALLATION V3';
const sha40=/^[a-f0-9]{40}$/,sha64=/^[a-f0-9]{64}$/;
const positive=n=>Number.isSafeInteger(n)&&n>0;
const fail=m=>{throw Error(m);};
const hex=(v,p)=>typeof v==='string'&&p.test(v);
const canonicalBase64=(s,max=200000)=>{
 if(typeof s!=='string'||s.length===0||s.length>max)fail('Bounded canonical bytes required');
 const b=Buffer.from(s,'base64');if(b.toString('base64')!==s)fail('Noncanonical base64');return b;
};
const gitBlob=bytes=>createHash('sha1').update(Buffer.from('blob '+bytes.length+'\0')).update(bytes).digest('hex');
async function head(api){
 const ref=await api('repos/'+signer+'/git/ref/heads/main');
 if(ref?.ref!=='refs/heads/main'||ref.object?.type!=='commit'||!hex(ref.object.sha,sha40))fail('Signer main unavailable');
 return ref.object.sha;
}
async function readFile(api,ref,file){
 const r=await api('repos/'+signer+'/contents/'+file+'?ref='+ref);
 if(r?.path!==file||r.type!=='file'||r.encoding!=='base64'||!positive(r.size)||r.size>100000||!hex(r.sha,sha40)||typeof r.content!=='string')fail('Exact published file unavailable');
 const b=canonicalBase64(r.content.replace(/\s/g,''));
 if(b.length!==r.size||gitBlob(b)!==r.sha)fail('Git blob mismatch');
 return Object.freeze({blob:r.sha,bytes:b});
}
async function ancestor(api,older,current){
 if(older===current)return;
 const c=await api('repos/'+signer+'/compare/'+older+'...'+current);
 if(c?.status!=='ahead'||c.merge_base_commit?.sha!==older||!positive(c.ahead_by)||c.behind_by!==0)fail('Published source is not an ancestor of current signer main');
}
async function requireProtectedRun(api,decision,approvedSignerCommit,issuedAt,now){
 const w=await api('repos/'+signer+'/actions/workflows/protected-mike-dormant-capacity-install.yml');
 if(w?.path!==workflow||!positive(w.id)||w.state!=='active')fail('Approved protected workflow unavailable');
 const id=decision.protectedApprovalRunId;
 const r=await api('repos/'+signer+'/actions/runs/'+id);
 if(r?.id!==id||r.repository?.full_name!==signer||r.workflow_id!==w.id||r.path!==workflow||r.head_sha!==approvedSignerCommit||r.head_branch!=='main'||r.event!=='workflow_dispatch'||r.run_attempt!==1||r.status!=='completed'||r.conclusion!=='success'||r.actor?.id!==owner||r.triggering_actor?.id!==owner)fail('Exact protected signing run mismatch');
 const jobs=await api('repos/'+signer+'/actions/runs/'+id+'/attempts/1/jobs?per_page=100');
 const names=['preflight','sign','prepare-publication'];
 if(jobs?.total_count!==3||!Array.isArray(jobs.jobs)||jobs.jobs.length!==3||names.some(name=>jobs.jobs.filter(j=>j.name===name&&j.run_id===id&&j.status==='completed'&&j.conclusion==='success').length!==1))fail('Exact protected signing jobs missing or failed');
 // GitHub timestamps are second-resolution; permit issue time is milliseconds. Require the real signing job window.
 const pre=jobs.jobs.find(j=>j.name==='preflight'),sign=jobs.jobs.find(j=>j.name==='sign'),publication=jobs.jobs.find(j=>j.name==='prepare-publication');
 const times=[r.run_started_at,pre.started_at,pre.completed_at,sign.started_at,sign.completed_at,publication.started_at,publication.completed_at].map(Date.parse);
 if(times.some(t=>!Number.isFinite(t))||times.some((t,i)=>i>0&&t<times[i-1])||!positive(issuedAt)||issuedAt<times[3]||issuedAt>=times[4]+1000||!positive(now)||times[6]>now)fail('Protected issuance chronology mismatch');
 const approvals=await api('repos/'+signer+'/actions/runs/'+id+'/approvals');
 if(!Array.isArray(approvals))fail('Protected approval history unavailable');
 const h=approvals.filter(a=>a?.environments?.some(e=>e.name==='alpha-v2-signing'));
 if(h.length!==1||h[0].state!=='approved'||h[0].user?.id!==owner||h[0].comment!==liveCapacityApprovalComment(decision))fail('Exact owner protected approval missing');
 return times[6];
}
async function requirePublication(api,decision,current,published,protectedCompleted,now){
 const branch='publish/mike-live-capacity-install-v3-'+decision.protectedApprovalRunId;
 const list=await api('repos/'+signer+'/pulls?state=closed&head='+encodeURIComponent('AlphaActivities:'+branch)+'&base=main&per_page=100');
 if(!Array.isArray(list)||list.length!==1||!positive(list[0]?.number))fail('Unique publication PR unavailable');
 const pr=await api('repos/'+signer+'/pulls/'+list[0].number);
 if(pr?.number!==list[0].number||pr.merged!==true||pr.state!=='closed'||!pr.merged_at||pr.merged_by?.id!==owner||pr.base?.ref!=='main'||pr.base?.repo?.full_name!==signer||pr.head?.ref!==branch||pr.head?.repo?.full_name!==signer||!hex(pr.head.sha,sha40)||!hex(pr.merge_commit_sha,sha40)||pr.commits!==1||pr.changed_files!==1)fail('Owner-merged exact publication required');
 const mergedAt=Date.parse(pr.merged_at);if(!Number.isFinite(mergedAt)||mergedAt<protectedCompleted||mergedAt>now)fail('Publication chronology mismatch');
 const files=await api('repos/'+signer+'/pulls/'+pr.number+'/files?per_page=100');
 if(!Array.isArray(files)||files.length!==1||files[0].filename!==path||files[0].status!=='added'||files[0].sha!==published.blob)fail('Publication PR must add only exact signed artifact');
 const original=await readFile(api,pr.head.sha,path);
 if(original.blob!==published.blob||!original.bytes.equals(published.bytes))fail('Published bytes differ from protected artifact PR');
 await ancestor(api,pr.merge_commit_sha,current);
 return Object.freeze({publicationPr:pr.number,publicationCommit:pr.merge_commit_sha,artifactBlob:published.blob});
}
// Metadata-only check exposed so disposable tests can exercise the exact GitHub evidence path without a production signing key.
// A successful metadata check is never an execution or migration authorization.
export async function reviewLivePublicationMetadata({api,decision,approvedSignerCommit,now=Date.now()}={}){
 if(typeof api!=='function'||!hex(approvedSignerCommit,sha40)||decision?.signerSourceCommit!==approvedSignerCommit)fail('Trusted reviewed signer pin required');
 liveCapacityApprovalComment(decision); // canonical validation
 const current=await head(api);
 const pub=await readFile(api,current,path);
 await ancestor(api,approvedSignerCommit,current);
 const manifest=JSON.parse(canonicalBase64(JSON.parse(pub.bytes.toString('utf8')).manifest).toString('utf8'));
 const completed=await requireProtectedRun(api,decision,approvedSignerCommit,manifest.issuedAt,now);
 const publication=await requirePublication(api,decision,current,pub,completed,now);
 if(await head(api)!==current)fail('Signer main drift during publication review');
 return Object.freeze({publication,signerMain:current,artifactBlob:pub.blob,migrationAuthorized:false,executionAuthorized:false});
}
export async function verifyPublishedLiveCapacityPermit({api,now=Date.now(),approvedSignerCommit}={}){
 if(typeof api!=='function'||!positive(now)||!hex(approvedSignerCommit,sha40))fail('Trusted independently reviewed signer commit and authenticated reader required');
 const current=await head(api);
 const pub=await readFile(api,current,path);
 const artifact=JSON.parse(pub.bytes.toString('utf8'));
 const manifest=JSON.parse(canonicalBase64(artifact?.manifest).toString('utf8'));
 if(manifest?.signerSourceCommit!==approvedSignerCommit||!positive(manifest.protectedApprovalRunId)||!hex(manifest.permitId,sha64)||manifest.aclDigest!==reviewedAclDigest)fail('Published permit target or reviewed release mismatch');
 const decision=makeLiveCapacityDecision({decision:decisionText,permit_id:manifest.permitId,acl_digest:reviewedAclDigest},manifest.protectedApprovalRunId,approvedSignerCommit);
 // Verify the current non-execution standing policy and live revocations; this deliberately does not read or reuse the consumed storage permit.
 const standingProbe=oldReadDecision({decision:'APPROVE EXACT MIKE 8019 STORAGE MIGRATION'},decision.protectedApprovalRunId,current);
 const revocations=await verifyStandingRead(standingProbe,api,{now});
 const verified=verifyLiveCapacityPermit(decision,artifact,revocations,{now});
 if(verified.migrationAuthorized!==true||verified.singleApplication!==true||verified.executionAuthorized!==false||verified.activationAuthorized!==false||verified.productionAllowed!==false)fail('Install-only permit required');
 await ancestor(api,approvedSignerCommit,current);
 await verifyLiveCapacitySource(decision,api);
 const completed=await requireProtectedRun(api,decision,approvedSignerCommit,verified.issuedAt,now);
 const publication=await requirePublication(api,decision,current,pub,completed,now);
 if(await head(api)!==current)fail('Signer main drift during publication verification');
 // Caller must repeat freshness and exact provider/receipt preflight immediately before any separately approved apply.
 return Object.freeze({decision,artifact,revocations,publication,signerMain:current,verifiedPermit:verified,liveExecutionAuthorized:false});
}
