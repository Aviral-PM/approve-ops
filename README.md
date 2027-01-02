# ApproveOps

[![Tests and evaluations](https://github.com/Aviral-PM/approve-ops/actions/workflows/evals.yml/badge.svg?branch=main)](https://github.com/Aviral-PM/approve-ops/actions/workflows/evals.yml)

An AI agent that can publish things should not be able to publish more than a human approved. ApproveOps is a local demonstration of one way to enforce that: a person approves one exact document, the tool writes that document once, and it refuses anything else, such as an edited version, a second copy or a replay of the same request. It is a command-line demo that runs on your own machine, not a service.

**Platform: this needs macOS with Swift 6 and the Apple command line tools. It will not build on Linux**, because it uses CryptoKit, Darwin and `xcrun`.

The rest of this page uses the project's own terms. The agent is the "maker". The human reviewer is the "checker". The approval is a single-use "grant". The component that enforces the rules is the "gate".

Can a maker publish more than the checker approved? In [63 local cases](EVALS.md), the gate blocked 52 attempts and allowed 11, with no unexpected decisions. Twelve processes tried to spend one grant concurrently. Only one document was written. The tests simulate the checker and measure local writes, not customer usage.

ApproveOps gates a local `publish(collection, name, body)` operation. Publication creates an immutable document in a SQLite collection. A human checks the full proposed document and signs its unique proposal ID. The gate verifies the signatures and the exact action before writing any document.

## Run the checks

Use macOS with Swift 6, the Apple command line tools and Python 3.9 or later. All checks run locally. CryptoKit, Foundation and SQLite come from the SDK. Python uses its standard library.

```sh
make build
make check
make eval
```

`make check` typechecks Swift with warnings as errors, runs strict Swift format lint and Python indentation checks, then drives the compiled CLI. `make eval` runs the suite again and writes [the measured cases](EVALS.md) after every assertion passes. Tests create disposable keys and databases in the system temporary directory. The checker confirmation is automated in tests.

## Sample run

> **Pending a real run.** The terminal output for this section has not been captured yet. It will be pasted here, unedited, from a run of the [walkthrough below](#try-one-publication) on macOS. It will show one approval, one publication, and the same publication request being refused with `used` when it is submitted a second time.

## Roles and trust

- The agent controls only the maker signing key. The maker can propose and request execution.
- A separate human controls the checker key and uses a trusted copy of the CLI to review, approve, refuse or withdraw. Enroll the two public keys through a trusted channel. Share the gate ID and verified maker public key with the checker.
- A trusted operator owns the database and runs `submit`. Give the agent a way to deliver signed messages to that command only. Keep the store path fixed. Keep the agent out of the operator and checker accounts.
- The gate authenticates distinct keys. It cannot tell if one person controls both keys or has automated the checker. The operator, executable, system clock and storage are trusted. An administrator can change the database or restore an old copy. Do not fork a live store or restore spent grants into service.
- This version protects its own local collections. It cannot mediate separate tools or credentials an agent already has. There is no network service, external delivery or general shell executor.

## Try one publication

This walkthrough puts all roles under one account for a local exercise. Use separate accounts for real separation. Run from the repo root in a fresh shell. Use a new temporary directory outside the repo. Only public key values are printed by `keygen`.

```sh
umask 077
ops=.build/approveops
work=$(mktemp -d)
maker=$("$ops" keygen "$work/maker.key")
checker=$("$ops" keygen "$work/checker.key")
gate=$("$ops" init "$work/store" "$maker" "$checker")
"$ops" propose "$work/maker.key" "$gate" team notes 'Ready to share' > "$work/proposal.request"
"$ops" submit "$work/store" < "$work/proposal.request"
"$ops" inspect "$maker" "$gate" < "$work/proposal.request"
```

Check the gate ID, collection, name and full body. The approval command verifies the signed proposal again and prints the exact review to stderr. Paste the full displayed ID when prompted. The signed approval expires in five minutes.

```sh
"$ops" approve "$work/checker.key" "$gate" "$maker" 300 "$work/proposal.request" > "$work/approval.request"
"$ops" submit "$work/store" < "$work/approval.request"
id=$("$ops" inspect "$maker" "$gate" < "$work/proposal.request" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
"$ops" run "$work/maker.key" "$gate" "$id" team notes 'Ready to share' > "$work/run.request"
"$ops" submit "$work/store" < "$work/run.request"
"$ops" read "$work/store" team notes > "$work/document.txt"
"$ops" audit "$work/store" "$id"
```

The document contains exactly `Ready to share`. Repeating the last submit returns `used`. The temporary directory contains both test keys. Discard it after the exercise. The test harness cleans up its own temporary directories automatically.

For a different proposal, use its inspected ID with one of these decisions. Submit the signed decision to the operator. Refuse while pending or withdraw after approval and before execution.

```sh
"$ops" refuse "$work/checker.key" "$gate" "$id" 'Wrong audience' | "$ops" submit "$work/store"
"$ops" withdraw "$work/checker.key" "$gate" "$id" 'Review changed' | "$ops" submit "$work/store"
```

## What the gate checks

1. [Wire.swift](Sources/ApproveOps/Wire.swift) accepts fixed-length JSON arrays of strings. Signatures cover the version, gate UUID, verb and all verb-specific fields, encoded as compact JSON with unescaped slashes. Each proposal includes a fresh UUID, operation, collection, name and exact body. SHA-256 of those encoded fields is the proposal ID. Identical actions have distinct IDs.
2. [The checker CLI](Sources/ApproveOps/main.swift) verifies the maker signature, shows the entire action with terminal controls and non-ASCII characters escaped, and requires the full ID. The checker signs the ID, gate, verb and absolute deadline using Ed25519. The approval lifetime is 1 to 86,400 seconds.
3. [Gate.swift](Sources/ApproveOps/Gate.swift) accepts a maker-signed run request with the ID and complete intended action. It rechecks both stored signatures, the proposal digest, gate, state and deadline, then compares the encoded action bytes. It executes only the verified proposal. Refusal, withdrawal, expiry and use are terminal. A mismatch leaves the exact original grant intact.
4. [Database.swift](Sources/ApproveOps/Database.swift) starts a SQLite immediate transaction before reading state. One writer at a time can spend a grant. Publication, consumption and audit commit together. A destination conflict consumes the grant and records `destination_exists`. A storage failure rolls back all three. A concurrent withdrawal takes effect if its transaction wins before execution.

Names and collections allow 1 to 64 lowercase ASCII letters, digits, underscores or hyphens. Bodies are 1 to 8,192 UTF-8 bytes. Signed requests are limited to 65,536 bytes. The CLI passes document text and reasons as arguments. Keep sensitive content out of shell history and process listings. Redirect raw `read` output to a file for untrusted documents.

## Audit and errors

`audit STORE [ID]` emits one JSON object per event, ordered by sequence. Each event records Unix seconds, verified role and public identity, operation, ID, signed request, outcome, reason and detail. Join the decision and execution to the proposal by ID to recover the exact authorized bytes. Rejected unauthenticated input has no trusted identity or retained payload. Local signing errors never reach the store. Database triggers reject updates and deletes to the log under normal use.

`submit` returns a JSON receipt. Exit 0 means the request succeeded, 1 means the gate denied it or publication conflicted, and 2 means a command, signing or storage error. Only a successful `published` receipt indicates a new document. If the client loses the response, inspect the audit by ID before retrying.
