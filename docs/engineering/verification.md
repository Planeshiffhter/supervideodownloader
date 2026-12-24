# Engineering Verification Standard

Every pull request and production batch in `Planeshiffhter/supervideodownloader` MUST pass all 4 vertical layers and all automated local/CI gates with **zero errors, zero warnings, and zero skipped tests**.

## 1. Local & CI Baseline Commands

```bash
# 1. Formatter check (zero diffs)
ruff format --check .

# 2. Linter check (zero errors, zero warnings)
ruff check .

# 3. Policy & PR evidence validator unit tests
node --test scripts/ci/verify-pr-evidence.test.mjs

# 4. Pytest suite with strict warnings-as-errors & JSON report output
QT_QPA_PLATFORM=offscreen uv run --no-sync python scripts/ci/run_pytest_json.py \
  --report /tmp/pytest-report.json \
  tests/test_prod_auth_guard.py <batch_test_files>

# 5. Fail-closed PR evidence & test-report gate
node scripts/ci/verify-pr-evidence.mjs \
  --test-report /tmp/pytest-report.json \
  --diff /tmp/pr.diff

# 6. Git hygiene check
git diff --check
```

## Production SQLite migration command

From a checkout or deployment containing the repository's migration files, run
the migration before starting any production services. Use the same database
path configured for those services:

```sh
uv run --no-sync python -m core.prod_platform migrate --database /path/to/production.sqlite
```

Use a database backup for an existing deployment and run the command under the
service account. The command prints a JSON schema report only on success and
returns nonzero if the database is not writable, the migration catalog is absent,
or a migration fails. Re-running the current migration catalog after success is
safe; it does not reset existing data. Start the service only after the command
exits successfully.

For a local process smoke test, launch the loopback health service and check
that it only responds after startup migrations succeed:

```sh
uv run --no-sync python -m core.prod_platform serve --database /path/to/production.sqlite --port 8080
curl --fail http://127.0.0.1:8080/healthz
```

This listener binds only to loopback and does not mount the transfer API.

## 2. Exact 4-Layer 100% Completion Checklist

1. **Layer 1 — Real Persistence & Migrations:** Normalized SQLite/SQL `IF NOT EXISTS` DDL migration in `db/migrations/` + live SQL repository classes using parameterized queries (`sqlite3` WAL mode). Zero volatile in-memory `dict`/`list` runtime adapters in production routes.
2. **Layer 2 — Complete Domain Logic & Real Cryptography:** Standard library/OpenSSL cryptography only (`HMAC-SHA256`, `SHA-256`, `PBKDF2-HMAC`, `hmac.compare_digest`, verified JWT/OIDC). Zero FNV-1a, MD5, or toy hashes. Per-tenant composite isolation, sliding-window circuit breakers (5 fails / 30s), adaptive token-bucket rate limiters (`429`), `Idempotency-Key` deduplication, optimistic locking (`409`), immutable usage ledgers, cascading deletes, DAG cycle checks, and CloudEvents 1.0 envelopes.
3. **Layer 3 — Real Auth, Validated Env Secrets & Dedicated Routes:** Every production route MUST wire through `app/services/prod_auth_guard.py` (DB SHA-256 API key `lookup_hash` + verified HMAC session tokens + validated env signing/encryption secrets). Never trust raw `x-tenant-id`, `x-actor-id`, `x-actor-roles`, or `x-actor-permissions`. Ship 1 dedicated schema-validated REST route per feature plus exact roadmap slug alias routes.
4. **Layer 4 — Mounted Interactive UI & Positive/Negative Regression Tests:** Mount interactive CRUD UI controls wired via authenticated `fetch()` (loading, empty, error, degraded, success states) plus positive and negative tests proving `400`, `401`, `403`, `409`, `429`, `200`, and `201` responses.

## 3. Master Tracker Safety Rule

Never write `Closes #1`, `Fixes #1`, `Resolves #1`, `Closes #2`, `Fixes #2`, or `Resolves #2` in commit messages or PR bodies. Always reference master tracking issues using:

```text
Part of #1 (R13-FXX)
Part of #2 (R13-FXX, R13-FYY)
```

### SQLite snapshot before rollout

Run `python -m core.prod_platform backup --database PATH --output PRIVATE_SNAPSHOT`
on a filesystem that supports hard links, with the output in a restricted
directory. Use a new output filename. The command takes a consistent SQLite
snapshot (including committed WAL changes), checks structural integrity and
foreign-key references, and never overwrites an existing file. A failed check
leaves the source untouched and does not publish a backup. A snapshot contains production data: handle it
under the same access and retention rules as the source database.

To rehearse recovery, copy the snapshot to a separate, restricted staging
location and run the migration and startup commands against that copy. Never
overwrite a database that a live process has open.

The local recovery test exercises an isolated restore, application startup,
and persisted tenant and revocation state. Before rollout, repeat the drill
in the target staging environment with approved data and verify the mounted
product routes. A successful local rehearsal is not a deployment sign-off.

### Opt-in F01 console and queue service

On a build containing both the shared foundation and F01, configure
`SVD_SIGNING_SECRET` and `SVD_ENCRYPTION_KEY` through the service's secret
manager. Then run:

```sh
uv run --no-sync python -m core.prod_platform serve --database PATH --port 8080 --f01-console
```

Open `http://127.0.0.1:8080/workspace/batch-9` and use a provisioned F01
operator credential. The listener remains on loopback; the option mounts only
F01 data routes and the shared console. It fails before listening if the
feature or its required configuration is absent. The API queues jobs but does
not start a network worker. This is not external deployment verification.

For an isolated, repeatable check of the composed launcher, run
`python -m scripts.ci.smoke_f01_runtime` from the repository root. It uses
a temporary database and exercises queue persistence across a restart.

### One approved F01 job

On a composed build containing the F01 worker, provision a private writable
artifact directory on a filesystem that supports hard links. On POSIX,
create it as the worker account with mode `0700`. The worker rejects a
symlink, a different owner, or any group/other permissions. Use a parent
path controlled by the worker or a trusted administrator. On Windows,
configure the folder ACL for the worker account; POSIX checks do not
validate Windows ACLs. Keep the directory outside web roots and shared
storage, and do not expose these files before quarantine checks.

Queue a job in the
console or API using an operator credential. Verify the source is authorized
and obtain its expected size and SHA-256 from a trusted source independently of
the download. From the same service account and queue database, run:

```sh
uv run --no-sync python -m core.prod_batch9.f01_worker \
  --database PATH --tenant TENANT_ID --transfer F01_TRANSFER_ID \
  --approved-url APPROVED_HTTPS_URL --approved-origin APPROVED_HTTPS_ORIGIN \
  --sha256 EXPECTED_SHA256 --output-dir PRIVATE_ARTIFACT_DIR
```

The host needs curl 8.4+ with HTTP/2 support and trusted certificates for the
approved origin. The job URL must match the operator-approved URL exactly. Use a
credential-free HTTPS URL without a query string or fragment. An origin
mismatch is rejected before the worker claims the job.
The one-job operator worker accepts up to 256 MiB per transfer. Larger
requests are rejected before queueing, and any older oversized jobs
are rejected by the local worker before they are claimed.
The worker runs one job, not a daemon; it does not run automatically on API
submission. The resulting local artifact is not served by the queue API.
Compare its receipt and status. The worker stages the file beside the
destination and writes a verified digest to the job before publishing it.
If it stops after reaching `verified`, rerun the same command with
`--resume-publication`. Recovery rechecks the saved digest and byte count,
does not contact the origin again, and refuses to replace unrelated files.
It can also return the existing receipt for a previously completed job.

If transport failed and the job is now `degraded`, resolve the cause and
rerun the same approved worker command with `--retry-degraded`. This is
an explicit new download with the same authorized URL, byte count, and
operator-supplied digest. It refuses to proceed if a pending or final file
already exists. Do not remove or replace unexplained files to force a retry.

For a job stranded in any other pre-verified state, reconcile its pending
file and database state manually; the worker does not infer verified state
or reclaim a possibly active worker.
Do not expose this command as a remote job-execution endpoint. External
staging, live queue-to-origin HTTP/3, range parallelism, and power-loss recovery still
require verification.

### Cancel a queued F01 transfer

With the F01 console enabled, an operator can POST JSON containing the
current `expected_version` to the transfer's status URL plus `/cancel`.
Only a queued job can be cancelled. If the version changed or a worker
already claimed the job, the request returns HTTP 409. After a lost
response, reconnect to the status URL or its `/events` stream to read the
durable result. A cancelled transfer is terminal; this operation does not
interrupt an active network transfer.

### Verify F01 HTTP/3 locally

From a checkout containing F01, use curl 8.4 or newer with both `HTTP2`
and `HTTP3` features, OpenSSL, and a runner that supports loopback UDP:

```sh
uv run --no-project --python 3.13 --with aioquic==1.2.0 \
  python -m scripts.ci.smoke_f01_http3
```

The smoke test starts an isolated QUIC listener and fetches known fixture
bytes through the production adapter. It requires an actual HTTP/3
response and verifies that an untrusted certificate or incorrect digest
cannot publish a file. No application dependencies or external URLs are
needed during the test. This does not exercise the job queue against a
public origin, multi-range concurrency, throughput, or production staging.

If a run fails, retain the failing case and both curl codes before
retrying. A message such as HTTP/2 status 7 after HTTP/3 status 28 means
the first attempt timed out and the fallback could not connect. It is
not evidence of certificate or digest rejection. A certificate error
does not trigger an HTTP/2 retry. Run this check on a runner that permits
loopback QUIC traffic; do not treat intermittent results as a release gate.

### File flush failures during publication

The POSIX worker flushes the staged bytes and their directory entry
before recording `verified`. It also flushes the published directory
entry before recording `completed`. If the job remains `verified` after
a flush error, check the filesystem and use `--resume-publication`;
recovery verifies the same bytes before retrying the final flush. A job
still in a pre-verified state requires manual reconciliation.

The Windows worker flushes file contents but does not flush directory
entries. These fault-injection tests are not a power-loss drill. Verify
the deployment filesystem and database behavior before making durability
guarantees.

### Verify an F02 artifact before counting the job complete

An F02 checkpoint reports the ranges recorded for a job. After all ranges
are checkpointed, the job is `verifying`, not `completed`. The internal
F02 service takes the tenant, job version, and a binary stream opened by
the trusted caller from its private artifact storage. It reads the entire
stream and records completion only if the size and expected digest match.
Queue requests supply exactly one of `expected_blake3` (BLAKE3-256) or the
legacy `expected_blake2b_256` (BLAKE2b-256). Both are 64 hex characters.
The installed, locked BLAKE3 binding is used for actual incremental
artifact hashing; checkpoint hashes remain BLAKE2b-256 and SHA-256.
The existing database TEXT column stores an algorithm tag `blake3:`
before a BLAKE3 digest so old workers cannot accept it as their legacy
digest. Do not run older workers on newly created BLAKE3 jobs. Existing
untagged records and legacy idempotency hashes are unchanged. A completed
record must contain its algorithm-specific verified artifact receipt;
revalidate legacy records without receipts before release.

Do not expose verification as an arbitrary local-path API. The digest
receipt does not prove quarantine release policy.

### Exercise F02 resume with an authorized HTTPS asset

In a checkout containing the F02 HTTPS range implementation, an operator
can invoke the internal service's `run_https_resume` method for a tenant
and job at its current version. The caller must open an exclusively owned
private partial file for that job, explicitly approve the exact credential-free
HTTPS asset URL, and provide its known strong ETag. Keep the file private.

The worker validates the source version, rechecks previously stored ranges,
fetches only missing or damaged ranges, and flushes each write before its
checkpoint is recorded. The HTTPS adapter accepts exact, unencoded 206
responses over verified TLS with public IPv4 addresses. It does not accept
redirects or alternate URLs. Each pass is bounded to 16 ranges of up to
8 MiB each, and the service verifies the complete artifact's expected
digest before marking it complete.

After an interruption, read the current job version and call the service
again with the same authorized URL and ETag. A changed ETag requires a new
fetch rather than reusing old checkpoint metadata. The test suite includes
an isolated TLS origin with a temporary OpenSSL certificate and actual
interruption/restart. Provide the OpenSSL executable in the test environment.

In a composed build, start the queue with
`python -m core.prod_platform serve --database PATH --f02-api`.
The authenticated F02 canonical collection
`/api/v2/supervideodownloader/resumable-blake3-weight-dataset-fetcher`
supports submission, status, listing and versioned cancellation.
The previous `/api/v2/supervideodownloader/resumable-dataset-fetcher/fetches`
path remains an alias against the same tenant-scoped queue and request keys.
The loopback workspace `/workspace/batch-9/f02` uses the canonical route.
Enter a test operator or viewer credential; it remains in page memory only.
Submit an authorized asset with a BLAKE3 digest and use Watch progress or
Cancel. Disconnect clears the credential, current records, and request
state. The console never launches the worker or publishes an artifact. Obtain the job ID and version from the queue. Only
a trusted local operator can invoke `python -m core.prod_batch9.f02_worker`
with the existing database, tenant, fetch ID, expected version, exact
approved URL, strong ETag and an existing private output directory.
Use `--help` for the argument names. The POSIX worker locks the private
job file, synchronizes its directory before recording checkpoints and
keeps the artifact at its private partial filename even on completion.
It never publishes an artifact.

Run `QT_QPA_PLATFORM=offscreen python -m scripts.ci.smoke_f02_browser`
in the composed checkout to exercise the real Qt Chromium workspace
against its isolated process (test credentials only). Run
`python -m scripts.ci.smoke_f02_runtime` in the composed checkout to
verify the opt-in listener, authorization, persisted queue and cancellation.
The authenticated `GET /fetches/{id}/events` suffix on the F02 collection
returns server-sent current-status snapshots and heartbeats. Connect
using the same protected credentials as the status endpoint. Each connection
is bounded to 30 seconds and closes on completion or cancellation; reconnect
to receive the current snapshot, not a historical replay. A revoked credential
terminates the stream before the next snapshot. The stream never includes
the source URL, artifact path or payload.
Run the feature tests to exercise the local operator worker and TLS range
adapter. The deployed scheduler, multi-stream transport, versioned external
contract and quarantine/release path still require separate verification.

### Verify hook and scanner persistence

Batch 10 usage and outbox helpers can join a caller-owned SQLite transaction.
The hook delivery and scanner use this to commit their receipts and side
effects together. On an outbox write error, verify that neither the receipt
nor the charge survives a fresh database connection. For delivery retries,
verify that repeated requests use the existing receipt and do not meter again.

These checks do not send a live webhook or move data into physical quarantine.
A scanner receipt is not release authorization. Keep downloaded artifacts
private until a separate release path validates the current policy and the
exact stored artifact.


### F14 workspace search and private artifact hold

In a composed build, use
`python -m core.prod_platform serve --database PATH --f14-search`.
The tenant-authenticated versioned F14 collection supports operator
checkpoint/document creation and viewer search. Indexing requests must
declare workspace provenance; transfer-origin documents cannot be indexed
until a separate release authority exists. Canonical F02 private IDs and
artifact-linked metadata are held; in the composed database known F08
artifact names and hashes are held even for a clean verdict. Legacy held
rows are excluded before ranking and from result counts, not deleted.
Reserved quarantine record and retained-file identities are also held,
including path aliases and nested explicit transfer provenance. Invalid
legacy vectors are excluded, and finite extreme vectors are normalized
before cosine scoring. Checkpoint mutations and receipts commit atomically.
Generic workspace text is a separate input class; callers must never
mislabel transfer data as workspace content. This is not a content-recognition
or external search-service guarantee.

Run `python -m scripts.ci.smoke_f14_runtime` with F14 and F08 installed
to verify the actual listener, search visibility, tenant isolation and
legacy index filtering. This does not test a production Meilisearch
deployment, a release workflow, or the P95 ranking target.

### F11 usage in the shared listener

With F11 installed, add `--f11-usage` to the common `serve` command.
It can run alongside F01, F02 and F14. Startup applies the foundation
migrations before mounting tenant-authenticated read-only usage reporting.
Query
`/api/v2/supervideodownloader/r07-telemetry-error-usage-metering-hook/transfer-usage`
with explicit UTC `start_date` and exclusive `end_date` (maximum 31 days).
Reports summarize persisted source ledgers and F01/F02/F08 lifecycle
workflow receipts. Workflow counts require the matching durable F13
poll receipt and held outbox envelope, not a caller-reported dispatch
or a historical simulated completion. Current run statuses are grouped
separately; the report is neither a signature audit nor billing authority,
and no new charge is created by reading.
With the updated F01, F13 and F11 installed, run
`python -m scripts.ci.smoke_f01_f13_f11_usage` to verify the actual
listener reports queued, local pending and acknowledged workflow receipts,
tenant isolation, restart and revocation. It uses a controlled local
transport fixture, no external workflow or origin.
A requested but missing feature fails startup instead of exposing health only.

With F01, F02, F11 and F14 installed together, run
`python -m scripts.ci.smoke_shared_runtime`. It checks one real listener,
persisted queue/usage, workspace search, restart, and credential revocation
across all four mounted HTTP surfaces using isolated fixture data.

### Batch 1 transactional receipts

F41 and F43 use the same Batch 1 transaction scope: an independent SQLite
write connection with an immediate transaction, so feature state, usage,
outbox and replay records commit together. Unscoped legacy calls retain
their own commits. The additive multipart size table is applied by the
existing migration catalog; old sessions remain unknown-sized until a
new upload is created. Never infer an exact object size from part count.
The local composition tests do not verify external transport or provider
receipts.

### F13 local receipt adapter

In a composed F13 build, a trusted local operator can use
`python -m core.prod_batch11.f13_local_delivery --help` to deliver one
held lifecycle notice to an explicitly selected, owner-only local directory.
The adapter publishes one immutable `RUN_ID.notice.json`. The receiver
must retain the notice and durably deduplicate by run ID before writing
`RUN_ID.receipt.json` atomically, containing exactly `run_id` and
`accepted: true`. A later explicit invocation checks the receipt, without
republishing or consuming another attempt. The notice contains only the run/source event IDs, event
type, lifecycle action and held status, not the artifact or original
payload. A missing acknowledgement is not proof of failure. Retry with
the same approved receiver directory; an expired claimed attempt requires
explicit `--recover`, and exhausted attempts are recorded as unknown.
A local receipt is not external DAG execution, publication, or billing.

### F17 private local partition backup drill

F17 snapshot metadata and caller-provided checksum verification are not
proof a remote object was stored or restored. In a composed F17 build,
a trusted operator can run `python -m core.prod_batch12.f17_local_backup --help`.
Use a signed existing tenant snapshot, an owner-only source directory,
a distinct owner-only object directory and an independent restore directory.
`store` validates size and hash before writing one non-overwriting,
fsynced object; the durable pending receipt allows retry after failure.
`drill` reads those stored bytes, checks the attestation and receipt,
and materializes and re-verifies an independent copy. Existing unclaimed
files are never treated as backup evidence. The local receipt blocks
catalog cascade until an explicit retention workflow exists.
A successful local drill is not a live Postgres restore or external
S3/R2/GCS backup. No cloud credentials or external network are used.

Batch11/12 transaction helpers share the exact versions used by F15/F16.
Batch12 caller transactions bind metadata, replay, usage and events;
the additive F17 local-object receipt table participates in the existing
17-migration catalog and never backfills a stored or restored claim.

### Batch 12 additive upgrade and F21 advisory cache accounting

The shared migration catalog includes the F19 durable review queue and F20
fixed-point monthly draft-accounting tables, matching the isolated F19/F20
branches. The upgrade does not invent review items or billing periods from
legacy aggregate records. Reapply the 17 migrations and verify tenant-bound
foreign keys before using either feature. Provider reconciliation and review
workflow approval are still required.

The F21 isolated branch exercises advisory LRU metadata accounting: replacement
and expiry respect a byte budget, writes are version-serialized, and the usage
ledger commits with the mutation. Its caller-reported latency numbers are not
measured transport evidence. It never stores or serves artifact bytes; do not
wire private or held transfer artifacts to this simulator. Real authorized
streaming, cache invalidation, request coalescing, and measured load acceptance
must be verified separately before release.

### Admin-only advisory F20 views

In a composed build containing F20, launch with `--f20-billing`. This
explicit option fails closed when F20 is absent or authentication secrets
are invalid. The GET views require an authenticated tenant admin or owner.

- `/api/v2/supervideodownloader/stripe-usage-metering-self-serve-billing/usage-preview?period=YYYY-MM`
  returns F02 checkpoint bytes and F01 verified held artifact size separately.
  These are local accounting observations, never provider charges or a
  cross-feature total. No checkout or invoice is generated.
- `/api/v2/supervideodownloader/stripe-usage-metering-self-serve-billing/entitlements/{id}/period?period=YYYY-MM`
  reads an existing local draft period; it does not create a period, expose
  billing contact data, or authorize payment. Other tenants receive 404.
- Run `python -m scripts.ci.smoke_f20_foundation` in a composed build with
  F01, F02 and F20. The smoke verifies the real listener and local fixture
  worker, read-only advisory views and restart/revocation. This does not
  establish payment-provider integration or production billing readiness.

### Operator local-import review API (F19)

Use `--f19-review` in a composed F19 build. The operator-only endpoints
under `/api/v2/supervideodownloader/zero-friction-importer-interactive-templates`
create an onboarding (`POST /onboardings`, JSON workspace_name/template_slug),
accept a caller-provided local export (`POST /onboardings/{id}/imports?format=idm_csv`,
raw application/octet-stream, maximum 1 MiB) and read the bounded review queue
(`GET /imports/{job_id}/items`). Both POSTs require an explicit operator API
key and a stable Idempotency-Key. GET onboarding/import lists support
limit (1–100) and offset. Lists and receipts never expose internal signing
material; requested items remain tenant-scoped and review-required.
Existing legacy replays without a bound actor are rejected rather than
manufacturing new or unauthorized receipts.

Run `python -m scripts.ci.smoke_f19_foundation` with F19 and F02 present.
The smoke confirms import does not start a job; an explicit separate operator
queue request supplies independently trusted fixture size and digest.
No remote download is implied. With the updated F19 feature present,
open `/workspace/batch-12/f19` on the same listener. An operator can
create a workspace, select a local export, and inspect review-required
links. The key stays in browser memory, requests omit cookies and redirects,
and links are rendered as inert text. Lost responses can be retried with
the same request key while the console remains connected. Disconnect clears
private results. Run `python -m scripts.ci.smoke_f19_browser` in the
composed F19/F02 build with Qt WebEngine (offscreen is supported).
This tests the review UI, not approval, remote download, or scheduling.
Durable approval and desktop template workflow remain acceptance work.

### F08 private quarantine retention

The Batch 10 migration preserves existing scan rows, prevents cascading
deletion of held verdicts, and adds a tenant-bound retention receipt. The
local POSIX operator command is:

`python -m core.prod_batch10.f08_local_retention --database DB --tenant TENANT --record RECORD --source-dir HELD_DIR --quarantine-dir PRIVATE_DIR`

Both directories must be separate and owner-only. Only a bound quarantined
transfer verdict can retain bytes; the held file must match its exact scan
receipt. The copy is fsynced, verified and never overwrites an existing
unrelated file. A completed pending copy can recover after an event-write
failure without rescanning or rebilling. An incomplete or unrelated file
requires explicit local operator reconciliation. The original remains held;
this is separate durable quarantine retention, not destructive movement,
malware execution, release authorization or a comprehensive antivirus engine.

Run `python -m scripts.ci.smoke_f08_local_retention` in a composed F01/F02/F08
build. The smoke uses harmless configured blocked-hash fixtures and never
contacts the external origins. With F14 present, add `--verify-search`
to the same smoke to verify that real retained artifact identities stay
out of workspace search while ordinary workspace results remain visible.
Production quarantine policy, scanner engine
coverage, access-control and deployment acceptance remain separate work.

### F09 local relationship administration

In a composed F09 build, use `serve --f09-rebac`. The shared listener
mounts `/api/v2/supervideodownloader/r22-authzed-rebac-tenant-isolation/policies`.
An admin or owner with an explicit API key can create a fail-closed policy
(JSON namespace and Idempotency-Key), or grant/revoke an exact local user
relationship with POST `/{policy_id}/relationships` and body object_ref,
relation, subject_ref, expected_version, active. Mutations serialize policy
revision and commit with replay, audit event and usage; a stale mutation
must be reconciled against the current revision rather than blindly retried.
A viewer can GET `/{policy_id}/self-check` with object_ref, relation, and
min_revision. Subject is derived from the authenticated local actor;
tenant and subject overrides are rejected. The returned decision describes
a local relationship only, never an external Authzed ZedToken or resource
release authorization. Actual Authzed and resource-enforcement integration
are separate work. Run `python -m scripts.ci.smoke_f09_foundation` with F09
present for isolated loopback grant/revoke, restart and credential tests.

### Tenant-shared F22 co-editing and presence

Use the composed F22 build with `serve --f22-collab`. The local collection
`/api/v2/supervideodownloader/r11-crdt-multiplayer-co-editing-presence/documents`
accepts operator-key POSTs for tenant-shared LWW register documents
(room_slug, title, initial_state, max_concurrent_editors) and
`/{doc_id}/delta` (operations, expected_version); both use stable
Idempotency-Key. Each operation carries key, clock and value or an
explicit deletion flag. Actor comes from the authenticated principal;
a conflicting actor claim is rejected. Concurrent stale revisions
require a fresh read and explicit retry. Identical replay returns a
receipt without re-metering. Snapshot, vector clock, usage, event and
receipt commit together. The bounded register order converges for
equal clocks; deletion wins same-actor/clock ties.
`/{doc_id}/presence` accepts cursor and lamport_clock. The capacity
check is serialized; idle editor slots expire after 60 seconds and an
older heartbeat cannot overwrite a newer cursor. GET `/{doc_id}` is
tenant-viewer authorized. Rooms are tenant-shared, not per-document
ACLs; do not use these routes for private artifacts or as release authority.
Run `python -m scripts.ci.smoke_f22_foundation` for two-client local
edits, conflict/retry, presence, restart and revocation. This is LWW
register collaboration, not a rich-text sequence CRDT, WebSocket
presence broadcast or external collaboration provider integration.

### F05 headless status listener

A build containing R13-F05 can opt in with `python -m core.prod_platform serve --database PATH --f05-rpc`. A provisioned daemon with an enabled status policy accepts operator API-key JSON-RPC status requests at `/api/v2/supervideodownloader/headless-json-rpc-daemon-sdk/{daemon_id}/rpc`. Use a unique string request ID for each fresh status read; retrying the same ID returns the original receipt, while current paused/denied policy still blocks the call. The listener intentionally rejects unimplemented methods rather than claiming a transfer or command executed. Run `python -m scripts.ci.smoke_f05_foundation` in the composed build to check tenant isolation, replay, restart and credential revocation. Provisioning UI, async transfer commands, external SDK distribution and deployment acceptance remain open.

### F23 executive overview

A composed build containing R13-F23 can enable `python -m core.prod_platform serve --database PATH --f23-analytics`. The admin-only GET `/api/v2/supervideodownloader/r37-embedded-analytics-executive-dashboards/overview` summarizes the authenticated tenant's persisted dashboard/receipt and transfer-state counts in one snapshot. It is not a completion, billing, or release verdict; it accepts no caller tenant or filter expression and exposes no embed issuance endpoint. Run `python -m scripts.ci.smoke_f23_foundation` in the composed build. Actual embedded widgets, report scheduling/delivery, granular data policies, and hosted acceptance remain open.

### F24 deterministic report PDF

A composed R13-F24 build can opt in with `python -m core.prod_platform serve --database PATH --f24-pdf`. The authenticated admin API uses explicit API keys and idempotency keys: POST `/api/v2/supervideodownloader/r01-deterministic-pdf-branded-report-export/templates` then POST `/reports` under the same API prefix; GET `/reports/{job_id}/pdf` downloads tenant-scoped, integrity-checked PDF bytes. The bounded paginated renderer supports the WinAnsi character set; unsupported text or oversized reports are rejected, not silently truncated. The PDF 1.4 artifact is not PDF/A certified. Run `python -m scripts.ci.smoke_f24_foundation` against the composed build; with Poppler installed it also verifies independent text extraction. Unicode fonts, archival conformance validation, UI and deployment acceptance remain open.

### F25 feature flag decisions

A composed R13-F25 build can opt in with `python -m core.prod_platform serve --database PATH --f25-flags`. The API prefix is `/api/v2/supervideodownloader/r16-feature-flags-controlled-rollout-sdk/flags`. Admins with explicit API keys configure flags with POST (stable idempotency key, explicit enabled and rollout percentage) and POST `/{flag_id}/update` (expected version). An authenticated viewer can POST `/{flag_id}/evaluate` with an empty JSON object to evaluate only their own subject; prerequisite flags must match that same subject transitively. Repeated unchanged results retain one assignment/usage receipt. Decisions are advisory product rollout eligibility, never resource access or authorization. Run `python -m scripts.ci.smoke_f25_foundation` to check the local listener. Product call-site integration, SDK distribution, UI and hosted acceptance remain open.

### F26 local comms review

A composed R13-F26 build can opt in with `python -m core.prod_platform serve --database PATH --f26-review`. The admin-only GET `/api/v2/supervideodownloader/r25-branded-email-edge-inbound-reply-pipe/review-overview` summarizes tenant-scoped pending domain, local draft metadata, held local reply receipt and legacy unverified counts. No DNS ownership verification, real DKIM, MTA-STS validation, SMTP delivery, external webhook, or automatic reply routing is implemented or exposed. Run `python -m scripts.ci.smoke_f26_foundation` using synthetic reserved-domain fixtures; no email is sent. Actual provider integration, verified domain ownership, sender validation, reviewed delivery, support UI and deployment acceptance remain open.

### F27 local enterprise audit integrity

A composed R13-F27 build can opt in with `python -m core.prod_platform serve --database PATH --f27-audit`. The admin-only GET `/api/v2/supervideodownloader/sso-saml-oidc-scim-immutable-audit-log/providers/{provider_id}/audit-integrity` validates every link in the tenant's persisted local proposal chain; returns counts, not subject details. Provider registration remains pending verification; retiring configuration preserves audit history. Local SCIM proposals do not grant relationships, establish identity, or provision accounts; no login callback is mounted. Append-only database guards are not externally anchored immutable storage. Run `python -m scripts.ci.smoke_f27_foundation` against synthetic fixtures. Live verified identity provider integration, real SCIM provisioning, external audit anchoring and release acceptance remain open.

### F28 workspace context graph

A composed R13-F28 + R13-F14 build can opt in with `python -m core.prod_platform serve --database PATH --f28-context`. The admin-only GET `/api/v2/supervideodownloader/r42-lightrag-multi-hop-context-enrichment/entities/{entity_id}/context?max_hops=2` walks only nodes explicitly bound to active, tenant-scoped F14 workspace documents (`entity_type=workspace_document`, attributes source_kind=workspace and f14_document_id). Reuses F14's held-artifact guard and rejects missing/paused or invalid persisted documents before traversal; graph summaries do not become context. Retrieval is bounded and returns inert excerpts with provenance, not generated answers, arbitrary file access or external model calls. Run `python -m scripts.ci.smoke_f28_foundation` in the composed build. Actual LightRAG service, semantic extraction/model integration, UI, load and release acceptance remain open.

### F29 local accessibility preview

A composed build with R13-F29 can explicitly mount `--f29-preview`. POST `/api/v2/supervideodownloader/r02-multilingual-tts-r10-voice-command-mode/preview` with an operator API key and JSON `{"text":"Your download is ready.","locale":"en-US","voice_id":"stock-slt"}`. Requires a locally installed FFmpeg build with the Flite filter and stock SLT voice. The response is an actual mono PCM16 WAV at 16 kHz with a byte digest; it is not stored, streamed to a third party, or billed as a completed TTS session. The preview is bounded to plain English text and one concurrent synthesis; missing engine or synthesis failure returns 503. No voice cloning, automatic command execution, or microphone capture. Run `python -m scripts.ci.smoke_f29_foundation` where that engine is installed. Multilingual voices, real VAD, Opus streaming, product command confirmation/execution, desktop UI, SLA and release acceptance remain open.

### F30 local OCR preview

A composed R13-F30 build can opt in with `--f30-preview`. POST a caller-authorized, single-page PNG directly to `/api/v2/supervideodownloader/r34-neural-ocr-r43-attachment-ingestion/preview` using an explicit operator API key and `Content-Type: image/png`. The local Tesseract engine with English language data extracts actual words with normalized bounding boxes and reported confidence. The source byte digest is returned. PNG payload, decoded dimensions and decompression, output tokens, upload time and extraction time are bounded; malformed input is rejected and missing engine returns 503. Preview output is untrusted data, requires review, is not persisted or indexed, and never authorizes held-artifact release. Imported caller token metadata has an independent review-required lifecycle, not proof of OCR or a billable extraction. Run `python -m scripts.ci.smoke_f30_foundation` where Tesseract English data and a local font are available. PDF/multipage, multilingual and neural fallback, real attachment review/retention integration, OWN-02 contract, SLA and release acceptance remain open.

### F31 offline deployment preflight

A composed R13-F31 build can opt in with `--f31-integrity`. Admin-only GET `/api/v2/supervideodownloader/air-gapped-sovereign-docker-helm-bundle/releases/{release_id}/integrity` returns local draft metadata integrity (not image verification or deployment authority). Release creation emits structured digest-pinned candidate values; a legacy catalog entry is not trusted as a verified draft. An operator with an existing initialized database and a local trusted OCI layout can run `python -m core.prod_batch15.f31_preflight --database PATH --tenant TENANT --release RELEASE --expected-version 1 --layout DIRECTORY` using configured production secrets. The CLI validates the draft, then checks OCI direct-image manifest, config and layer descriptor bytes and sizes, with bounded reads and no symlink traversal. It does not pull, unpack, execute or deploy images, verify external image signatures or uncompressed diff IDs, render a Helm chart or certify an air-gapped cluster. Run `python -m scripts.ci.smoke_f31_foundation` for an isolated synthetic OCI layout and authenticated metadata smoke. Actual signed release assets, SBOM, Helm/Docker packaging, target platform and offline reconciliation, cold boot SLA and deployment acceptance remain open.

### F32 declarative filename preview

A composed R13-F32 build can opt in with `--f32-preview`. The explicit admin API at `/api/v2/supervideodownloader/sandboxed-plugin-marketplace-hook-runtime/plugins` accepts catalog metadata (slug, semver, capabilities, dependencies, declared package digest) with an idempotency key; the initial state is review-required, not an installed executable. POST `/{plugin_id}/review` with the exact declarative manifest text and expected version. Only a dependency-free manifest declaring the built-in `filename_preview` normalization is eligible. POST `/{plugin_id}/filename-preview` with a filename and stable idempotency key returns a suggested plain filename, never renames a file or executes code. Disable with `/{plugin_id}/disable` and expected version; subsequent preview and replay are rejected. All routes require explicit admin credentials, scoped to the actor and tenant. No packages downloaded, no plugin code, external webhooks, filesystem changes, marketplace installation or resource access grants. Run `python -m scripts.ci.smoke_f32_foundation`. Real isolated third-party runtime, marketplace package provenance, broader capability mediation, product integration, performance SLA and hosted deployment remain open.

### F33 workspace localization preview

A composed R13-F33 build can opt in with `--f33-i18n`. Admin-only POST `/api/v2/supervideodownloader/full-i18n-rtl-regional-compliance-pack/bundles` accepts canonicalizable language/script/region tags and bounded message maps with an explicit idempotency key. POST `/bundles/{bundle_id}/update` requires the owning admin and expected version. Viewer GET `/resolve?locale=ar-EG` returns only four workspace labels, per-key fallback provenance and script-aware direction for the credential's tenant. `/workspace/batch-15/f33` previews these labels in a real browser with memory-only credential, text-only rendering, logical CSS and immediate reset on disconnect or access failure. Raw bundle and deterministic compressed-size budgets apply; regional and retention settings remain advisory, not proof of compliance or enforced deletion. Run `python -m scripts.ci.smoke_f33_foundation` with Qt WebEngine in an isolated fixture. Full ICU extraction, complete product translations, locale formatting, accessibility review, policy implementation, hosted acceptance and deployment remain open.

### F34 offline preference preview

With R13-F34 composed, opt in using `--f34-pwa`. Explicit operator API key and stable idempotency keys are required for POST `/api/v2/supervideodownloader/offline-first-responsive-pwa-push-alerts/cursors` (device ID), `/{cursor_id}/sync` (exact acknowledged sequence, expected version, bounded density/sort preferences), and `/{cursor_id}/draft-alert` (local draft only). The browser at `/workspace/batch-15/f34/` provides a responsive preference form and in-memory queued retry. Its scoped service worker caches only four fixed public shell assets. No API responses, device IDs, credentials, or queued mutations are persisted in browser storage. Reload discards pending changes; a lost response can be retried while the tab remains open with the same idempotency key. Older cursors are unverified; new local drafts never contact push endpoints. Run `python -m scripts.ci.smoke_f34_foundation` in an isolated Qt WebEngine environment. Full IndexedDB/OPFS queue, installability, production Web Push consent/subscription/delivery, product mutation integration and Lighthouse SLA remain open; no actual push sent.

### F35 local product review checklist

A composed R13-F35 build can opt in with `--f35-review`. The explicit admin API at `/api/v2/supervideodownloader/self-optimizing-autonomous-domain-agent-v2/runs` creates an inert review label and plan consisting only of `f01_status_summary` and/or `f02_status_summary`, with a stable idempotency key and bounded advisory budget. POST `/{run_id}/review-next` with expected version and stable key explicitly records one actual tenant-scoped aggregate status query. It reads at most 10,001 status rows and returns no URL, artifact ID, unknown status text or payload. GET the same run to inspect its local record; POST `/complete` only after all planned checks, or `/cancel` to stop. No autonomous steps, models, external tools, self-modification, spend or release authority. Local checksum detects inconsistent stored review metadata, not an external immutable audit. Legacy records are unverified. Run `python -m scripts.ci.smoke_f35_foundation` with isolated synthetic transfer states. Full research feature, controlled model integration, human approval boundary for any side effects, contract, performance and release acceptance remain open.

### F36 local topology review

With the F36 feature module present, `python -m core.prod_platform serve --database PATH --f36-routing` mounts an admin-only local topology plan and routing review. The review explicitly labels home affinity as advisory; it never routes requests or claims measured RPO, live replication, or failover. Explicit local fixture events use tenant/actor ownership, deterministic HLC/region ordering (or home priority), replay receipts, and atomic ledger/outbox writes. Legacy active labels are unverified. Run `python -m scripts.ci.smoke_f36_foundation` in the composed checkout. Geo-DNS, regional storage transport, actual recovery tests and measured global P95 remain release requirements.

### F37 private marketplace review

With the F37 module present, `python -m core.prod_platform serve --database PATH --f37-review` mounts explicit admin-only draft, proposed grant, owner review and retirement routes. Manifest digest and advisory price do not indicate verification, payment or publication. Proposals expire and retirement revokes them while retaining history; no credentials are returned, no external organization receives access, and legacy labels are unverified. Run `python -m scripts.ci.smoke_f37_foundation` with synthetic data in the composed checkout. Real approved artifact release, federation trust, license validation, entitlement enforcement, payment reconciliation and hosted acceptance remain open.

### F38 standalone local web workspace

With the F38 module present, `python -m core.prod_platform serve --database PATH --f38-workspace` mounts the private profile API and public inert shell at `/workspace/batch-16/f38/queue`. Create a local profile with the authenticated API, then connect to it with an explicit admin credential. Bootstrap is tenant/actor scoped and reads bounded persisted F01/F02 queue status, not live transfer progress. Settings persist a versioned theme; unsupported modules display degraded state. The shell sends an actual deny-by-default CSP and never follows the declared origin or persists credentials. `python -m scripts.ci.smoke_f38_foundation` runs the synthetic API and browser test without sibling services. The shared R05 design contract, actual transfer controls/streams, feeds/storage/RPC integration, identity and billing, full WCAG and measured Web Vitals remain acceptance requirements.

### F39 native offline build review

With the F39 feature module present, `python -m core.prod_platform desktop-review --database PATH` opens a native Qt window against an existing local database and configured secrets. An explicit local admin credential and owned draft identifier are required for each review; select an ordinary local file (64 MiB maximum). Actual selected bytes are streamed through SHA-256 in a worker, metadata and access are rechecked, and the UI reports digest match or mismatch. It does not launch, install, sign, update or contact the declared release location; no credential or file content is persisted by this tool. Legacy signed labels are unverified. Run `QT_QPA_PLATFORM=offscreen python -m scripts.ci.smoke_f39_foundation` in a composed checkout to verify synthetic fixture match, tamper, isolation, revocation and native widget state. Full offline download execution, shared native shell contract, OS vault/tray, delta reconciliation, signed/notarized installers and platform/performance checks remain release requirements.

### F40 integration evidence and standalone fallback

With F40 present, `python -m core.prod_platform serve --database PATH --f40-review` mounts owner-scoped local integration review. A reported test/feature count remains a claim; the response separately reports observed local schema presence and selected registered routes, neither of which certifies functionality. No identity token forwarding, peer request or release occurs. Legacy certification labels remain unverified. In an exact composed checkout containing F36/F37/F38/F40, `python -m scripts.ci.smoke_f40_foundation` exercises their real local API calls and restarts with F40 alone, proving the local review remains available while optional routes are absent. Cross-repository SDK/OIDC/ReBAC and CloudEvents integrations, measured fallback drills across real peers, global acceptance and independent release approval remain open.

### F42 local range evidence and synthetic diagnostic

With F42 present, `python -m core.prod_platform serve --database PATH --f42-review` mounts admin-only owner-scoped range receipt status and a fixed synthetic cache diagnostic. Explicit local byte submissions record only length/digest metadata; no payload is stored or served and no network byte usage is charged. Exact replay is atomic; inconsistent length, changed content, foreign owner and deleted receipts fail closed. The bounded synthetic diagnostic reads actual built-in bytes with owner-scoped LRU keys, measured local sample hits/misses/eviction; it is not an NVMe or ARC benchmark and does not release any artifact. Run `python -m scripts.ci.smoke_f42_foundation` with synthetic data. Real authorized immutable artifact integration, NVMe/io_uring & adaptive ARC, throughput/P95 and hosted acceptance remain required.

### F44 local shard integrity

With F44 present, `python -m core.prod_platform serve --database PATH --f44-review` mounts an admin-only owner-scoped shard plan and review API. An operator may select an explicitly authorized local file using `python -m core.prod_batch1.f44_local_file --database PATH --job ID --expected-version N --file PATH` (local admin key prompted; access rechecked before committing). The bounded streaming SHA-256 check validates supported safetensors header metadata and exact tensor byte extents without loading weights or executing files; other formats are digest-only. A successful result is held, not authorized to serve or execute; no network byte charge and no automatic mirror request. `python -m scripts.ci.smoke_f44_foundation` checks synthetic file bytes and authenticated restart. Real HF/Xet/LFS transport, trusted revision/manifest provenance, defensive scanning/release, external failover performance and hosted acceptance remain open.

### R13-F45 local dual-hash review

Compose the F45 feature branch with this foundation and run
`python -m scripts.ci.smoke_f45_foundation`. The opt-in
`serve --database PATH --f45-review` command registers admin-only POST
`/api/v2/supervideodownloader/blake3-content-hash-deduplicator/receipts`
(raw octet-stream, 1 MiB bound, explicit idempotency key) and owner-scoped GET
`/receipts/{chunk_id}` beneath the same prefix. Actual BLAKE3 and SHA-256
plus exact byte length are computed locally. Replays and duplicate metadata
are actor scoped; usage/outbox/receipt writes are atomic. No payload or
storage locator is retained, no storage is accessed, and no network savings
or release authorization is certified. Legacy storage claims are not adopted.
Production cross-job authorization, physical content-addressed storage,
reference lifecycle and measured savings remain unverified.

### R13-F46 local swarm manifest and piece review

Compose F46 with this foundation and run `python -m scripts.ci.smoke_f46_foundation`.
`serve --database PATH --f46-review` mounts admin-key-authenticated local
manifest POST and owner-scoped GET at
`/api/v2/supervideodownloader/bittorrent-webseed-hybrid-swarm/reviews`
plus POST `/{swarm}/pieces/{index}` (bounded octet-stream, explicit expected
version and declared peer/webseed source label). Exactly one SHA-256 per piece
and exact byte lengths including the final short piece are required. Local
receipt completeness is independent of any untrusted transfer counters;
manifest provenance, physical retention, origin offload, tracker/peer transport,
HTTP/3 and external release are not proven. No tracker or WebSeed is contacted,
no automatic tunnel is selected and no network usage/savings are billed.
The prior unpinned/overridable fetch path is unavailable pending authorized
transport integration. Legacy rows are not promoted to verified evidence.

### R13-F47 local creator archive metadata review

Compose F47 with this foundation and run `python -m scripts.ci.smoke_f47_foundation`.
`serve --database PATH --f47-review` mounts admin-only POST/owner GET under
`/api/v2/supervideodownloader/creator-oauth-archive-importer/archives`.
Create requests declare platform, channel_id, requested_scope, local_permission
and local_limit; this is permission for caller-owned local metadata, not
platform OAuth consent. Owner POST `/{archive}/items` imports bounded item ID/title
batches with expected_version and Idempotency-Key; GET lists up to 100 sorted
items with optional after cursor. POST revoke/retire accepts expected_version;
revocation blocks future imports/replays/listing, retirement deletes item rows
and redacts cached responses. No provider credentials, video/audio retrieval,
provider quota claims or outbound API calls are enabled. A provider-registered
OAuth client, trusted callback, server-side code exchange, account ownership,
revocation/refresh integration and provider-specific acceptance remain open.
Legacy token rows are not exposed or adopted.

### R13-F48 local retained-fragment review

Compose F48 with this foundation and run `python -m scripts.ci.smoke_f48_foundation`.
`serve --database PATH --f48-review` mounts owner-scoped admin review at
`/api/v2/supervideodownloader/growing-file-live-stream-ingest/reviews`.
POST creates inert stream metadata, POST `/{ingest}/fragment` accepts an
octet-stream up to 1 MiB with expected version and contiguous moof sequence.
Private SQLite retention commits exact bytes, digest, segment index,
checkpoint, ledger and outbox atomically. GET `/{ingest}/integrity` recomputes
the whole retained SHA-256 and chained offsets without exposing bytes.
Retire deletes retained rows and leaves receipt history. Limits: 4096
segments and 64 MiB per review. Legacy rows are not adopted; no path,
token hash or payload is returned. Synthetic box fixtures verify structural
moof/mfhd/mdat checking, not playable media, codec/timing integrity or
ingest-to-edit latency. Actual authorized live capture, crash-safe growing-file
projection, full ISO BMFF parser, edit UI, scanner/release and staging remain open.

### R13-F49 client-owned opaque ciphertext

Compose F49 with this foundation. Run `node --test scripts/ci/f49_client.test.mjs`
and `python -m scripts.ci.smoke_f49_foundation`. Opt-in
`serve --database PATH --f49-review` mounts administrator-key-authenticated
local stream creation, owner-specific chunk POST/GET and retirement under
`/api/v2/supervideodownloader/client-side-e2ee-streaming/streams`.
Use a fresh client-only AES-256-GCM key per stream, with a separate random
client key label. Actual WebCrypto uses bound tenant/actor/stream/key/index AAD;
the server sees only opaque ciphertext and nonce, not key/plaintext. It checks
bounded encoding, exact ciphertext digest, contiguous index, nonce uniqueness
within stream, replay, owner scope and atomic legacy-free persistence.
A client, not the server, verifies AEAD authentication.
No server encrypt/decrypt or KMS rotation; legacy mislabeled envelopes are not
adopted. Retired active ciphertext rows are removed, not a claim of physical
erasure or backup crypto-shredding. Client key persistence/recovery, recipient
sharing, independently audited end-to-end protocol, UI and measured CPU/hosted
acceptance remain open.

### F50 local mirror fixture review
A composed F50 build enables `--f50-review` with the configured signing and encryption secrets and authenticated admin credentials. POST a private review with 2–16 candidate labels, expected SHA-256 and size (1 MiB maximum); POST raw local fixture bytes to `/api/v2/supervideodownloader/adaptive-multi-mirror-failover/reviews/{review_id}/checks/{candidate}`; GET the review for exact digest/size receipts and the first matching fixture. Labels are not URLs; no fetching, live SLA, content release, or actual failover is implied. Exact duplicate checks replay; conflicting bytes require a new review. Run `python -m scripts.ci.smoke_f50_foundation` in the composed checkout. External transport, durable circuit state, review retention policy, and real deployment acceptance remain open.

### F51 fixed operator-region policy review
A composed F51 build enables `--f51-review` only with an explicitly configured `SVD_F51_DEPLOYMENT_REGION` and comma-separated `SVD_F51_ALLOWED_REGIONS`, plus existing validated secrets. Local admin API key POST to `/api/v2/supervideodownloader/geo-egress-policy/reviews` with a declared region and Idempotency-Key, GET by review ID. It checks declared versus fixed configuration; an alternative region is not selected even if listed. No live location proof, network binding, proxy, routing override, direct fallback, or speed claim is provided; no transport is authorized. A changed policy invalidates earlier matching receipts. Run `python -m scripts.ci.smoke_f51_foundation` in a composed build. Independently configured deployment policy, retention, and production security acceptance remain open.

### F52 private branded intake and operator watch folder
A composed F52 build enables `--f52-review`, with a local static admin shell at `/workspace/batch-3/f52` and authenticated API at `/api/v2/supervideodownloader/branded-portal/portals`. The owner-scoped portal holds up to 64 MiB, each selected file up to 1 MiB; exact basename/digest replay is free, differing bytes at the same name conflict. No payload is publicly served or cleared; metadata tags are hints only. The operator may create the private 0700 folder named by the generated portal ID under the database's configured storage root; scan is explicit, bounded, descriptor-based, never follows symlinks or reads multi-link/nonregular files, and never overwrites or deletes original files. Portal retirement deletes active held rows, not operator inputs or backups. Run `QT_QPA_PLATFORM=offscreen QTWEBENGINE_DISABLE_SANDBOX=1 python -m scripts.ci.smoke_f52_foundation` only with isolated synthetic fixtures. Production full malware scanning, broader ReBAC, durable quotas/retention and storage security, background watcher and hosted acceptance remain open.

### F53 local defensive screening with F52 held receipts
Use composed F52/F53 build flags `--f52-review --f53-review`. The authenticated admin API at `/api/v2/supervideodownloader/pre-transfer-malware-gate/policies` supports bounded policy creation, raw fixture checks and POST `/{policy_id}/held` with the existing F52 upload ID and expected policy version. The latter verifies owner/tenant, still-held status, exact stored digest and byte length in one transaction. It records source-bound receipts only, does not modify/release the F52 payload, and refuses stale/retired or changed bytes. Header hints, SHA-256 blocklist and bounded literal markers are conservative screening, not YARA/container verification or complete antivirus; no "allow" verdict or live network savings is asserted. Budget overruns reject (bounded operations, not hard scheduling deadline). Run `python -m scripts.ci.smoke_f53_foundation` against exact composed local fixture code. External trusted scanner adapter/definitions, quarantine disposition, durable throttling, retention/security and production acceptance remain open.

### F54 private local resumable upload
Use a composed F54 build with `--f54-review`. The local authenticated admin collection `/api/v2/supervideodownloader/resumable-tus/uploads` implements a bounded TUS 1.0 subset, not TUS v2 certification. OPTIONS advertises creation and termination; empty POST requires Upload-Length, Tus-Resumable 1.0.0, X-Object-Label, X-Expected-SHA256 and Idempotency-Key. HEAD reports exact committed offset; PATCH requires Upload-Offset and application/offset+octet-stream (max 1 MiB), DELETE retires active held bytes. Exact lost-ack replay returns the current offset; conflicting replay fails. Owner-scoped reservation bounds 64 MiB per upload/128 MiB per owner. GET metadata and /integrity never return bytes; final digest must match expected digest for verified-held status, still not release. No provider signing credentials/adapter are configured; /presign fails closed, not a fake S3 URL. Run `python -m scripts.ci.smoke_f54_foundation`. Full protocol interoperability, secure staging/retention/storage, real authorized S3 integration, scanner and deployment acceptance remain open.
