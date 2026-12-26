// Non-executable review template. No credential access, signing, or migration executor.
// The trusted host must install the connected adapter; mock responses are fixture evidence only.
import {createHash} from 'node:crypto';
import {originalBytes,originalSha256,reviewGuardParts} from './mike-dormant-capacity-wrapper.mjs';
const sha=x=>createHash('sha256').update(x).digest('hex');
export const target=Object.freeze({projectRef:'zkmpjxqalntloinlaxmh',organizationId:'fbdiqyhrqlgzafffknjp',host:'db.zkmpjxqalntloinlaxmh.supabase.co'});
const priorVersion='20261225024014',priorName='mike_8019_exact_private_storage_permit_b9b85ae0';
const identities=Object.freeze({manifest:'2317619faf249e05d051f95075c76dec84b4a8a69ddf05415be96686d53ef410',instance:'5312393298dd8648df88fe9b793a18ac5536586e9b003389862fcfd230d02015',path:'3388da71719f1e772e1828bcc2ab4cfbc2deacf1d4d67dba05e5466cc32ee418'});
const fixtureIdentities=Object.freeze({manifest:'c92489433c5cccfcb4c9fda12682497f770673b4e384139874255ef95f72118a',instance:'2f9205e1d75d1d67e7e669dae5b87bcba5d26394a71836e9dbba437289c31ddb',path:'4738b9a08092b449a9baf84fc35638c0d7e3bb8d43af8afda6c6552afa67094c'});
const roles="'mike_capacity_owner_review','mike_capacity_telemetry_review','mike_capacity_reservation_review','mike_capacity_accounting_review'";
const policies="'alpha_v2_mike_private_bucket_read','alpha_v2_mike_evidence_create','alpha_v2_mike_evidence_diagnostic_create','alpha_v2_mike_evidence_diagnostic_read','alpha_v2_mike_evidence_read','alpha_v2_mike_fresh_baseline_create','alpha_v2_mike_fresh_baseline_read'";
const expected=Object.freeze({currentUser:'postgres',sessionUser:'postgres',database:'postgres',major:'17',canCreateRoles:true,isSuperuser:false,canCreate:true,lockPrivileges:true,priorMigrationCount:'1',capacitySchemaCount:'0',capacityRoleCount:'0',registrationCount:'1',matchingRegistration:'1',completionCount:'0',objectCount:'6',matchingOriginal:'1',privateBucketCount:'1',policyCount:'7'});
export const catalogSql=`SELECT jsonb_build_object(
 'currentUser',current_user,'sessionUser',session_user,'database',current_database(),'major',(current_setting('server_version_num')::int/10000)::text,
 'canCreateRoles',(SELECT rolcreaterole FROM pg_catalog.pg_roles WHERE rolname=current_user),
 'isSuperuser',(SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user),
 'canCreate',has_database_privilege(current_user,current_database(),'CREATE'),
 'lockPrivileges',(SELECT bool_and(has_table_privilege(current_user,v.rel,'SELECT') AND has_table_privilege(current_user,v.rel,'UPDATE,DELETE,TRUNCATE')) FROM (VALUES ('engine_v2.command_center_8019_execution'),('engine_v2.command_center_8019_completion'),('storage.objects'),('storage.buckets')) v(rel)),
 'priorMigrationCount',(SELECT count(*)::text FROM supabase_migrations.schema_migrations WHERE version='${priorVersion}' AND name='${priorName}'),
 'capacitySchemaCount',(SELECT count(*)::text FROM pg_catalog.pg_namespace WHERE nspname='engine_v2_mike_capacity'),
 'capacityRoleCount',(SELECT count(*)::text FROM pg_catalog.pg_roles WHERE rolname IN (${roles})),
 'registrationCount',(SELECT count(*)::text FROM engine_v2.command_center_8019_execution WHERE assignment_id='8019'),
 'matchingRegistration',(SELECT count(*)::text FROM engine_v2.command_center_8019_execution WHERE assignment_id='8019' AND encode(sha256(convert_to(manifest_digest,'UTF8')),'hex')='${identities.manifest}' AND encode(sha256(convert_to(instance_id,'UTF8')),'hex')='${identities.instance}'),
 'completionCount',(SELECT count(*)::text FROM engine_v2.command_center_8019_completion WHERE assignment_id='8019'),
 'objectCount',(SELECT count(*)::text FROM storage.objects WHERE bucket_id='alpha-v2-mike-evidence'),
 'matchingOriginal',(SELECT count(*)::text FROM storage.objects WHERE bucket_id='alpha-v2-mike-evidence' AND encode(sha256(convert_to(name,'UTF8')),'hex')='${identities.path}' AND metadata->>'size'='146773'),
 'privateBucketCount',(SELECT count(*)::text FROM storage.buckets WHERE id='alpha-v2-mike-evidence' AND public=false),
 'policyCount',(SELECT count(*)::text FROM pg_catalog.pg_policies WHERE schemaname='storage' AND policyname IN (${policies}))
 ) AS observation`;
const guard=`DO $$ BEGIN
 IF current_database()<>'postgres' OR current_user<>'postgres' OR session_user<>'postgres' THEN RAISE EXCEPTION 'exact migration principal required'; END IF;
END $$;`;
const fixtureGuard=`DO $$ BEGIN
 IF current_database()<>'mike_capacity_fixture' OR current_user<>'mike_fixture_migrator' OR session_user<>'mike_fixture_migrator' THEN RAISE EXCEPTION 'distinct live-layout fixture only'; END IF;
END $$;`;
const exactBeforeFor=identities=>`DO $$ BEGIN
 IF (SELECT count(*) FROM engine_v2.command_center_8019_execution WHERE assignment_id='8019' AND encode(sha256(convert_to(manifest_digest,'UTF8')),'hex')='${identities.manifest}' AND encode(sha256(convert_to(instance_id,'UTF8')),'hex')='${identities.instance}')<>1 OR
 (SELECT count(*) FROM storage.objects WHERE bucket_id='alpha-v2-mike-evidence' AND encode(sha256(convert_to(name,'UTF8')),'hex')='${identities.path}' AND metadata->>'size'='146773')<>1 OR
 (SELECT count(*) FROM supabase_migrations.schema_migrations WHERE version='${priorVersion}' AND name='${priorName}')<>1 OR
 (SELECT count(*) FROM pg_catalog.pg_policies WHERE schemaname='storage' AND policyname IN (${policies}))<>7 THEN RAISE EXCEPTION 'exact prior Mike prerequisite differs'; END IF;
END $$;`;
const templateTarget='alpha-dev-live-review-only';
const refusal=`DO $$ BEGIN RAISE EXCEPTION 'LIVE TEMPLATE ONLY: independently reviewed target-bound consumer and distinct protected permit required'; END $$;`;
function replaceOnce(s,a,b){if(s.split(a).length!==2)throw Error('Unexpected exact marker');return s.replace(a,()=>b);}
function commonGuard(principal,identitySet){
 // Prior to copying rows, replace the fixture-only principal check with the explicitly selected target guard.
 const p=reviewGuardParts.before.indexOf('LOCK TABLE');
 if(p<0)throw Error('Missing guard boundary');
 return principal+'\n'+reviewGuardParts.before.slice(p)+exactBeforeFor(identitySet);
}
const liveBefore=refusal+'\n'+commonGuard(guard,identities);
const liveReceipt=reviewGuardParts.receipt.replaceAll('disposable-fixture-only',templateTarget);
export const liveWrapperSha256=sha(JSON.stringify({version:1,mode:templateTarget,target,catalogSql,before:liveBefore,receipt:liveReceipt,after:reviewGuardParts.after}));
function compile(original,before,receipt,permitId,digest){
 if(!Buffer.isBuffer(original)||original.length!==originalBytes||sha(original)!==originalSha256)throw Error('Exact original bytes required');
 let s=original.toString('utf8');
 const a='SELECT pg_advisory_xact_lock(1840098019, 36);\n';
 const b="RESET ROLE;\n-- Revoke only our temporary grant, not the bootstrap superuser's ADMIN-only grant.\n";
 s=replaceOnce(s,a,a+before);
 s=replaceOnce(s,b,b+receipt.replace('__PERMIT__',permitId).replace('__SOURCE__',originalSha256).replace('__WRAPPER__',digest));
 if(!s.endsWith('COMMIT;\n'))throw Error('Exact terminal commit required');
 return s.slice(0,-8)+reviewGuardParts.after+'COMMIT;\n';
}
function exactObservation(o){if(!o||typeof o!=='object'||Array.isArray(o)||Object.keys(o).length!==Object.keys(expected).length||Object.entries(expected).some(([k,v])=>o[k]!==v))throw Error('Live catalog does not match the exact dormant prerequisite');return o;}
function verifyProject(p){if(!p||p.id!==target.projectRef||p.ref!==target.projectRef||p.organization_id!==target.organizationId||p.status!=='ACTIVE_HEALTHY'||p.database?.host!==target.host)throw Error('Exact linked Alpha Dev project not verified');}
export async function constructLiveReviewPlan(original,hostAdapter){
 // Adapter interface is a trusted host dependency: no request body can supply or override it in a future consumer.
 // This function never returns execution authority, even if mocked or compromised. No migration method is called.
 const selector=Object.freeze({projectRef:target.projectRef});
 const started=Date.now();
 verifyProject(await hostAdapter.getProject(selector));
 const rows=await hostAdapter.readOnlyCatalog(Object.freeze({...selector,query:catalogSql}));
 if(!Array.isArray(rows)||rows.length!==1||Object.keys(rows[0]??{}).join(',')!=='observation')throw Error('Exact catalog response required');
 const observation=exactObservation(rows[0].observation);
 verifyProject(await hostAdapter.getProject(selector));
 const ended=Date.now();if(ended<started||ended-started>60_000)throw Error('Stale target observation');
 // An invalid placeholder and unconditional refusal prevent a live executable package from being produced.
 const sql=compile(original,liveBefore,liveReceipt,'__DISTINCT_FUTURE_LIVE_PERMIT__',liveWrapperSha256);
 return Object.freeze({kind:'alpha-v2-mike-live-capacity-review-template-v1',target,originalSha256,liveWrapperSha256,templateSha256:sha(sql),observationSha256:sha(JSON.stringify(expected)),observedAt:ended,sql,migrationAuthorized:false,executionAuthorized:false,signingAuthorized:false});
}
export function composeLiveLayoutFixture(original,permitId){
 if(typeof permitId!=='string'||!(/^[a-f0-9]{64}$/).test(permitId))throw Error('Synthetic fixture permit required');
 const mode='distinct-live-layout-disposable-fixture';
 const receipt=reviewGuardParts.receipt.replaceAll('disposable-fixture-only',mode);
 const before=commonGuard(fixtureGuard,fixtureIdentities);
 const digest=sha(JSON.stringify({version:1,mode,before,receipt,after:reviewGuardParts.after}));
 const sql=compile(original,before,receipt,permitId,digest);
 return Object.freeze({kind:mode,sql,wrapperSha256:digest,executionAuthorized:false});
}

// Static guard text for distinct v3 package review; no exposed SQL executor.
export const capacityV3GuardText=Object.freeze({before:commonGuard(guard,identities),fixtureBefore:commonGuard(fixtureGuard,fixtureIdentities),receipt:reviewGuardParts.receipt,after:reviewGuardParts.after});
