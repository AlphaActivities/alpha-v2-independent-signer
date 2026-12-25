-- Review only. Do not apply before independent fallback approval.
-- Existing identity and private bucket must be verified before deployment.
begin;
create policy alpha_v2_mike_fresh_baseline_read on storage.objects
for select to authenticated using (
  bucket_id = 'alpha-v2-mike-evidence'
  and (select engine_v2.is_mike_evidence_storage_identity())
  and name in ('fresh-baseline-review/8019/82c04237483c2e89478310e3517e2cfc4ab3d7c7e4bf38b46b5d1c802251c43c/390.png', 'fresh-baseline-review/8019/82c04237483c2e89478310e3517e2cfc4ab3d7c7e4bf38b46b5d1c802251c43c/820.png', 'fresh-baseline-review/8019/82c04237483c2e89478310e3517e2cfc4ab3d7c7e4bf38b46b5d1c802251c43c/1440.png')
);
create policy alpha_v2_mike_fresh_baseline_create on storage.objects
for insert to authenticated with check (
  bucket_id = 'alpha-v2-mike-evidence'
  and (select engine_v2.is_mike_evidence_storage_identity())
  and name in ('fresh-baseline-review/8019/82c04237483c2e89478310e3517e2cfc4ab3d7c7e4bf38b46b5d1c802251c43c/390.png', 'fresh-baseline-review/8019/82c04237483c2e89478310e3517e2cfc4ab3d7c7e4bf38b46b5d1c802251c43c/820.png', 'fresh-baseline-review/8019/82c04237483c2e89478310e3517e2cfc4ab3d7c7e4bf38b46b5d1c802251c43c/1440.png')
);
-- No UPDATE or DELETE grant. Existing historical policies remain unchanged.
commit;
