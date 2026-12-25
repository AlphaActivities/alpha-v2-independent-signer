-- Review only. Apply only after protected owner approval and isolated DB tests.
-- No new grants; authenticated already has SELECT on storage.buckets.
begin;
create policy alpha_v2_mike_private_bucket_read on storage.buckets
for select to authenticated using (
  id = 'alpha-v2-mike-evidence'
  and public is false
  and (select engine_v2.is_mike_evidence_storage_identity())
);
commit;
