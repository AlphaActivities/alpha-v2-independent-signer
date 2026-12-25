# Mike 8019 private storage migration decision, review only

The permanent owner policy (standing v2, valid until revoked) is unchanged. Its live diagnostic verified the exact package but explicitly denied migration execution and assignment execution. This separate workflow proposes a one-time, 24-hour-fresh migration permit, not a new standing policy and not an assignment execution grant.

## Exact target

- Supabase Alpha Systems Development Engine, project zkmpjxqalntloinlaxmh. No production or client data access.
- Private bucket alpha-v2-mike-evidence, Mike 8019 only.
- Reviewed engine commit 8b3edc77426fd201f240b6bf8097d1817c27b783.
- Bundle digest 6b8ba1395355b200c537e2502645f012fde0247a55a6fc2c17bab2d1d073d0d4.
- Storage objects: SELECT/INSERT for exactly the three immutable fresh baseline keys 390/820/1440, existing dedicated identity only. Buckets: SELECT for the exact private bucket only. No UPDATE, DELETE, grants, bucket changes or capacity ledger DDL.
- The two SQL fixture copies are solely for signer unit tests. Real application must use bytes freshly retrieved from the pinned engine commit, never execute fixture files in the signer.
- The two files contain independent BEGIN/COMMIT transactions. Do not mark complete if either fails. Use an independently reviewed application procedure preserving the exact SQL statement semantics and recheck catalog state after every operation. If partial, stop and reconcile the exact policies before any retry. Never drop historical policies or original evidence.

## Protected process

1. Independently review and merge this source PR; no signing or SQL has occurred.
2. Owner manually dispatches Protected Mike 8019 storage migration decision on main, chooses APPROVE EXACT MIKE 8019 STORAGE MIGRATION. DENY by default.
3. Preflight rechecks the current published standing signature with the pinned key, revocation list, protected owner approval, original successful signing run and exact nine machine checks and package bytes. It binds the exact project/bucket/commit/digest/source/run into a new approval comment.
4. Owner copies the precise preflight-generated comment into alpha-v2-signing Review deployments, then approves. The protected job checks actor, first attempt, exact environment, exact text, current main and evidence before signing. It cannot run SQL.
5. Publication job verifies the signature, pushes only a new publication branch and refuses overwrite; independently review signed publication PR into main. Never merge from the signing workflow.
6. Before application independently re-read live Cloudflare diagnostic instance mike-8019-standing-review-v2-51097993758-header (one historical successful read-only receipt; not an assertion by the signer), exact active signed permit and protected approval/run history, current signer head and revocations, exact SQL bytes and live catalog. Verify private bucket, existing authenticated identity, RLS, original evidence, no fresh keys/receipt, all three policies absent, no unexpected policy drift. Permit valid only for one application and within 24 hours from signing. Record exact permit ID and resulting policy state; never replay after application.
7. Post-application read-only inspect all three new policy predicates and role scopes, retained policies and original evidence. Validate dedicated identity with actual private authenticated storage probes only under their own approved scope. If no safe non-mutating test is possible, report rather than fake evidence.
8. Capacity ledger migration, authoritative resource telemetry, assignment execution, visual capture, staging publication or customer/production access remain separately gated. No additional spending. No credentials in chat.

The signer does not query Cloudflare or Supabase and cannot certify current live provider state. The operator must verify it immediately before the one-time migration.
