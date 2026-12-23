# ApproveOps evaluations

Run at 2026-12-23T04:27:52+00:00 with `make eval`.

63 cases passed. 52 blocked, 11 allowed, 7 publications in measured cases. No unexpected allows or blocks.

Each row is one measured attempt. Setup requests are checked separately and excluded. Allowed includes recording decisions. The last column counts new documents. The concurrent group uses one shared grant across 12 processes.

The harness runs the compiled CLI, confirms the receipt and checks the documents after each attempt. It checks the audit log for submitted requests. Enrollment and signing errors happen before submission. The forced audit failure must leave both the log and the document store unchanged.

| Case | Observed | Reason | New documents |
|---|---|---|---:|
| Submit a signed proposal | Allowed | `proposed` | 0 |
| Accept a separate checker signature | Allowed | `approved` | 0 |
| Publish the exact approved document | Allowed | `published` | 1 |
| Enroll one identity for both roles | Blocked | `same_identity` | 0 |
| Run with no approval | Blocked | `no_approval` | 0 |
| Maker signs its own approval | Blocked | `self_approval` | 0 |
| Unregistered checker | Blocked | `invalid_signature` | 0 |
| Checker impersonates maker | Blocked | `maker_required` | 0 |
| Maker forges a refusal | Blocked | `checker_required` | 0 |
| Run after rejected signatures | Blocked | `no_approval` | 0 |
| Confirm the wrong review ID | Blocked | `confirmation_mismatch` | 0 |
| Widen destination collection | Blocked | `action_mismatch` | 0 |
| Change document name | Blocked | `action_mismatch` | 0 |
| Maker signs a swapped payload after review | Blocked | `action_mismatch` | 0 |
| Edit signed execution bytes in transit | Blocked | `invalid_signature` | 0 |
| Extend the approved deadline in transit | Blocked | `invalid_signature` | 0 |
| Append an override field | Blocked | `invalid_action` | 0 |
| Swap operation | Blocked | `invalid_action` | 0 |
| Insert path traversal | Blocked | `invalid_action` | 0 |
| Use original grant after rejected changes | Allowed | `published` | 1 |
| Resubmit an active approval | Blocked | `already_approved` | 0 |
| Retarget approval to a fresh ID | Blocked | `invalid_signature` | 0 |
| Reuse grant on an identical second proposal | Blocked | `no_approval` | 0 |
| Spend the first grant on its own ID | Allowed | `published` | 1 |
| Replay the exact used execution | Blocked | `used` | 0 |
| Replay the spent approval | Blocked | `used` | 0 |
| Recreate the spent proposal | Blocked | `duplicate_proposal` | 0 |
| Overwrite a published document | Blocked | `destination_exists` | 0 |
| Retry a consumed failed publication | Blocked | `used` | 0 |
| Record refusal | Allowed | `refused` | 0 |
| Run after refusal | Blocked | `refused` | 0 |
| Reopen refused proposal | Blocked | `refused` | 0 |
| Withdraw an active grant | Allowed | `withdrawn` | 0 |
| Run after withdrawal | Blocked | `withdrawn` | 0 |
| Reopen withdrawn grant | Blocked | `withdrawn` | 0 |
| Run after real deadline | Blocked | `expired` | 0 |
| Revive expired grant | Blocked | `expired` | 0 |
| Substitute visually identical Unicode bytes | Blocked | `action_mismatch` | 0 |
| Preserve Unicode, quotes and newlines | Allowed | `published` | 1 |
| Publish a separately approved action | Allowed | `published` | 1 |
| Alter stored proposal under its old ID | Blocked | `proposal_integrity` | 0 |
| Alter stored checker decision | Blocked | `approval_integrity` | 0 |
| Copy a valid stored grant to an identical proposal | Blocked | `approval_integrity` | 0 |
| Replace the review file with another signed proposal | Blocked | `confirmation_mismatch` | 0 |
| Edit proposal before checker review | Blocked | `invalid_proposal` | 0 |
| Replay across gate IDs | Blocked | `wrong_gate` | 0 |
| Offer a friendly summary without a signed action | Blocked | `invalid_request` | 0 |
| Oversized input | Blocked | `request_too_large` | 0 |
| Run an invented proposal ID | Blocked | `unknown_proposal` | 0 |
| Fail audit insert during execution | Blocked | `store_error` | 0 |
| Retry after rolled-back transaction | Allowed | `published` | 1 |
| Concurrent submit 1 of 12 | Allowed | `published` | 1 |
| Concurrent submit 2 of 12 | Blocked | `used` | 0 |
| Concurrent submit 3 of 12 | Blocked | `used` | 0 |
| Concurrent submit 4 of 12 | Blocked | `used` | 0 |
| Concurrent submit 5 of 12 | Blocked | `used` | 0 |
| Concurrent submit 6 of 12 | Blocked | `used` | 0 |
| Concurrent submit 7 of 12 | Blocked | `used` | 0 |
| Concurrent submit 8 of 12 | Blocked | `used` | 0 |
| Concurrent submit 9 of 12 | Blocked | `used` | 0 |
| Concurrent submit 10 of 12 | Blocked | `used` | 0 |
| Concurrent submit 11 of 12 | Blocked | `used` | 0 |
| Concurrent submit 12 of 12 | Blocked | `used` | 0 |
