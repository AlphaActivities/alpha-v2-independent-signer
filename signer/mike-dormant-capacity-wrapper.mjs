// Review-only deterministic package composition. Intentionally no live executor.
// This SQL is accepted ONLY in the named disposable test database and role.
import {createHash} from 'node:crypto';
export const originalSha256='58f6999d3618bd0fb82cdb35d12361a43348daf021d00e630ed4ab20c3c0461b';
export const originalBytes=13933;
const sha=x=>createHash('sha256').update(x).digest('hex');
const hex=/^[a-f0-9]{64}$/;
const before=`
DO $$ BEGIN
 IF current_database()<>'mike_capacity_fixture' OR current_user<>'mike_fixture_migrator' THEN
  RAISE EXCEPTION 'disposable fixture only; no live target port';
 END IF;
END $$;
LOCK TABLE engine_v2.command_center_8019_execution, engine_v2.command_center_8019_completion, storage.objects, storage.buckets IN SHARE MODE;
CREATE TEMP TABLE mike_before_execution ON COMMIT DROP AS SELECT to_jsonb(t) AS row_data FROM engine_v2.command_center_8019_execution t WHERE assignment_id='8019';
CREATE TEMP TABLE mike_before_completion ON COMMIT DROP AS SELECT to_jsonb(t) AS row_data FROM engine_v2.command_center_8019_completion t WHERE assignment_id='8019';
CREATE TEMP TABLE mike_before_objects ON COMMIT DROP AS SELECT to_jsonb(t) AS row_data FROM storage.objects t WHERE bucket_id='alpha-v2-mike-evidence';
CREATE TEMP TABLE mike_before_bucket ON COMMIT DROP AS SELECT to_jsonb(t) AS row_data FROM storage.buckets t WHERE id='alpha-v2-mike-evidence';
DO $$ BEGIN
 IF (SELECT count(*) FROM pg_temp.mike_before_execution)<>1 OR (SELECT count(*) FROM pg_temp.mike_before_completion)<>0 OR
 (SELECT count(*) FROM pg_temp.mike_before_objects)<>6 OR (SELECT count(*) FROM pg_temp.mike_before_bucket)<>1 OR
 EXISTS(SELECT 1 FROM pg_temp.mike_before_bucket WHERE row_data->'public' <> 'false'::jsonb) THEN
 RAISE EXCEPTION 'fixture preservation precondition differs'; END IF;
END $$;
`;
const receipt=`
SET LOCAL ROLE mike_capacity_owner_review;
CREATE TABLE engine_v2_mike_capacity.installation_receipt (
 permit_id text PRIMARY KEY CHECK(permit_id ~ '^[a-f0-9]{64}$'),
 target text NOT NULL CHECK(target='disposable-fixture-only'),
 source_digest text NOT NULL CHECK(source_digest ~ '^[a-f0-9]{64}$'),
 wrapper_digest text NOT NULL CHECK(wrapper_digest ~ '^[a-f0-9]{64}$'),
 installed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE engine_v2_mike_capacity.installation_receipt ENABLE ROW LEVEL SECURITY;
ALTER TABLE engine_v2_mike_capacity.installation_receipt FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_only ON engine_v2_mike_capacity.installation_receipt TO mike_capacity_owner_review USING(true) WITH CHECK(true);
REVOKE ALL ON engine_v2_mike_capacity.installation_receipt FROM PUBLIC;
INSERT INTO engine_v2_mike_capacity.installation_receipt(permit_id,target,source_digest,wrapper_digest) VALUES ('__PERMIT__','disposable-fixture-only','__SOURCE__','__WRAPPER__');
DO $$ BEGIN
 IF (SELECT count(*) FROM engine_v2_mike_capacity.state WHERE singleton AND NOT enabled AND NOT retired AND pin IS NULL AND batch_id IS NULL)<>1 OR
 EXISTS(SELECT 1 FROM engine_v2_mike_capacity.batch) OR EXISTS(SELECT 1 FROM engine_v2_mike_capacity.reservation) OR
 (SELECT count(*) FROM engine_v2_mike_capacity.installation_receipt)<>1 THEN RAISE EXCEPTION 'dormant state or receipt mismatch'; END IF;
END $$;
RESET ROLE;
`;
const after=`
DO $$ BEGIN
 IF EXISTS((SELECT row_data FROM pg_temp.mike_before_execution EXCEPT ALL SELECT to_jsonb(t) FROM engine_v2.command_center_8019_execution t WHERE assignment_id='8019') UNION ALL (SELECT to_jsonb(t) FROM engine_v2.command_center_8019_execution t WHERE assignment_id='8019' EXCEPT ALL SELECT row_data FROM pg_temp.mike_before_execution)) OR
 EXISTS((SELECT row_data FROM pg_temp.mike_before_completion EXCEPT ALL SELECT to_jsonb(t) FROM engine_v2.command_center_8019_completion t WHERE assignment_id='8019') UNION ALL (SELECT to_jsonb(t) FROM engine_v2.command_center_8019_completion t WHERE assignment_id='8019' EXCEPT ALL SELECT row_data FROM pg_temp.mike_before_completion)) OR
 EXISTS((SELECT row_data FROM pg_temp.mike_before_objects EXCEPT ALL SELECT to_jsonb(t) FROM storage.objects t WHERE bucket_id='alpha-v2-mike-evidence') UNION ALL (SELECT to_jsonb(t) FROM storage.objects t WHERE bucket_id='alpha-v2-mike-evidence' EXCEPT ALL SELECT row_data FROM pg_temp.mike_before_objects)) OR
 EXISTS((SELECT row_data FROM pg_temp.mike_before_bucket EXCEPT ALL SELECT to_jsonb(t) FROM storage.buckets t WHERE id='alpha-v2-mike-evidence') UNION ALL (SELECT to_jsonb(t) FROM storage.buckets t WHERE id='alpha-v2-mike-evidence' EXCEPT ALL SELECT row_data FROM pg_temp.mike_before_bucket)) THEN RAISE EXCEPTION 'preservation mismatch'; END IF;
 IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid JOIN pg_roles r ON c.relowner=r.oid WHERE n.nspname='engine_v2_mike_capacity' AND c.relkind='r' AND c.relrowsecurity AND c.relforcerowsecurity AND r.rolname='mike_capacity_owner_review' AND c.relname IN ('state','batch','reservation','installation_receipt'))<>4 THEN RAISE EXCEPTION 'forced RLS or ownership mismatch'; END IF;
 IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('mike_capacity_owner_review','mike_capacity_telemetry_review','mike_capacity_reservation_review','mike_capacity_accounting_review') AND (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls)) THEN RAISE EXCEPTION 'role privilege mismatch'; END IF;
 IF EXISTS(SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid WHERE r.rolname IN ('mike_capacity_owner_review','mike_capacity_telemetry_review','mike_capacity_reservation_review','mike_capacity_accounting_review') AND (m.member<>(SELECT oid FROM pg_roles WHERE rolname=current_user) OR m.set_option OR m.inherit_option)) THEN RAISE EXCEPTION 'unexpected role membership'; END IF;
 IF (SELECT count(DISTINCT r.oid) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid WHERE r.rolname IN ('mike_capacity_owner_review','mike_capacity_telemetry_review','mike_capacity_reservation_review','mike_capacity_accounting_review') AND m.member=(SELECT oid FROM pg_roles WHERE rolname=current_user) AND m.admin_option AND NOT m.set_option AND NOT m.inherit_option)<>4 THEN RAISE EXCEPTION 'expected ADMIN-only migrator recovery membership missing'; END IF;
 IF EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid CROSS JOIN (VALUES ('mike_capacity_telemetry_review'),('mike_capacity_reservation_review'),('mike_capacity_accounting_review')) AS rr(name)
 WHERE n.nspname='engine_v2_mike_capacity' AND c.relkind='r' AND has_table_privilege(rr.name,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')) THEN RAISE EXCEPTION 'unexpected runtime table grant'; END IF;
 IF EXISTS(SELECT 1 FROM pg_namespace n CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) acl WHERE n.nspname='engine_v2_mike_capacity' AND acl.grantee=0) OR
 EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) acl WHERE n.nspname='engine_v2_mike_capacity' AND c.relkind='r' AND acl.grantee=0) OR
 EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl WHERE n.nspname='engine_v2_mike_capacity' AND acl.grantee=0) THEN RAISE EXCEPTION 'public capacity privilege'; END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid CROSS JOIN (VALUES ('mike_capacity_telemetry_review'),('mike_capacity_reservation_review'),('mike_capacity_accounting_review')) AS rr(name)
 WHERE n.nspname='engine_v2_mike_capacity' AND has_function_privilege(rr.name,p.oid,'EXECUTE') IS DISTINCT FROM
 CASE rr.name WHEN 'mike_capacity_telemetry_review' THEN p.proname='publish_batch' WHEN 'mike_capacity_reservation_review' THEN p.proname IN ('reserve','resume','lookup') ELSE p.proname IN ('record_terminal','settle') END) THEN RAISE EXCEPTION 'unexpected runtime function grants'; END IF;
END $$;
`;
export const wrapperSha256=sha(JSON.stringify({version:1,before,receipt,after}));
function insertOnce(content,anchor,addition){
 if(content.split(anchor).length!==2)throw Error('Expected unique source marker');
 return content.replace(anchor,()=>anchor+addition);
}
export function composeDisposableMigration(original,permitId){
 if(!Buffer.isBuffer(original)||original.length!==originalBytes||sha(original)!==originalSha256||!hex.test(permitId??''))throw Error('Exact source or fixture permit mismatch');
 let sql=original.toString('utf8');
 sql=insertOnce(sql,'SELECT pg_advisory_xact_lock(1840098019, 36);\n',before);
 sql=insertOnce(sql,'RESET ROLE;\n-- Revoke only our temporary grant, not the bootstrap superuser\'s ADMIN-only grant.\n',receipt.replace('__PERMIT__',permitId).replace('__SOURCE__',originalSha256).replace('__WRAPPER__',wrapperSha256));
 if(!sql.endsWith('COMMIT;\n'))throw Error('Missing exact terminal commit');
 sql=sql.slice(0,-8)+after+'COMMIT;\n';
 return Object.freeze({sql,sqlSha256:sha(sql),originalSha256,wrapperSha256,target:'disposable-fixture-only',liveExecutionAuthorized:false});
}

// Immutable guard text for the separate live review template (not an executor).
export const reviewGuardParts=Object.freeze({before,receipt,after});
