# Mike standing owner policy v2 (review proposal)

The signed v1 record stays immutable. It has a signed expiration timestamp and must not be treated as valid after that timestamp. V2 is a distinct policy with no expiration field. Its scope is Mike assignment 8019, the exact reviewed engine commit, original manifest, migration digest and nine independently verified workflow runs. Production, customer data and additional spend remain prohibited. This is not an execution grant.

The standing decision remains valid until revoked or superseded. Runtime review must read the signed v2 slot and revocation ledger from the same authenticated current main commit, check the pinned Ed25519 key and the new protected workflow ID, check exact owner dispatch/approval and machine records, and recheck head after verification. No fallback to expired v1. Revocation or unavailable evidence must fail closed. A future supersession must be a separately reviewed protected publication and revoke the previous ID. The v2 first-publication workflow refuses to overwrite the slot.

After reviewing and merging this source-only PR, the owner must explicitly dispatch the new protected workflow on main, with the exact reviewed commit, migration digest, and nine workflow references. Choose APPROVE STANDING FRESH BASELINE 8019. The preflight run summary supplies a new run-specific comment. Approve the protected signing environment with that exact comment. Never reuse the v1 comment. The final job verifies and pushes the signed artifact branch only, with no bot PR creation. Open a PR containing exactly the v2 signed file, verify signature, scope, successful workflow, owner review and no expiry, and merge independently. No keys or environment settings change.

A separate signed short-lived execution grant and all runtime gates remain mandatory. Do not execute any assignment, deploy production or spend money as part of this policy change.

Baseline reviewed engine commit: 8b3edc77426fd201f240b6bf8097d1817c27b783
Migration bundle digest: 6b8ba1395355b200c537e2502645f012fde0247a55a6fc2c17bab2d1d073d0d4
