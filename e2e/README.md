# CamAdmiral E2E lab

This suite exercises the built CamAdmiral container only through its HTTP,
RTSP, browser, process, and persistent-volume boundaries. It does not import
CamAdmiral application modules.

The isolated Docker Compose lab covers:

- standalone Docker-only launcher startup and shutdown, generated admin credentials, live
  HTTP access, hardened runtime settings, safe repeated execution, and state-preserving restart
- manual and full RTSP discovery on a non-default connected private subnet
- multicast ONVIF discovery plus bounded learned-neighbor ONVIF and RTSP
  probing on an oversized /16 subnet without a per-address sweep
- persistent detected/custom subnet selection and routed unicast ONVIF plus
  RTSP discovery within a bounded custom CIDR
- explicit IP discovery and adoption through a synthetic ONVIF camera
- unauthenticated and authenticated RTSP adoption
- two direct RTSP cameras added through the real browser from distinct paths on one DNS
  endpoint, including exact-duplicate rejection, decoded source verification, scan and restart
  persistence, independent Frigate resources, recovery when the DNS endpoint moves to another
  private address, isolated path failure, and isolated unadopt cleanup
- incorrect camera-credential rejection
- empirical H.264 metadata and automatic recording/detection role selection
- periodic cache-only camera thumbnails, snapshots, and authenticated stable downstream RTSP URLs
- two downstream consumers sharing one physical-camera session
- reversible camera disable and enable
- camera unadopt cleanup, including removal from a real Frigate target,
  plus persistent stable-identity block and unblock
- out-of-band managed-stream deletion and automatic runtime-drift repair
- go2rtc child failure without a CamAdmiral container restart
- synthetic camera outage across a CamAdmiral restart and recovery without user action
- recovered media overriding stale offline scan state in camera summary counts
- persisted availability buckets across camera outage and recovery
- complete CamAdmiral container restart with stable IDs, paths, and secrets
- real Frigate 0.17 through a remote container-network API URL, per-camera LAN and
  localhost configuration previews, global detect-FPS inheritance, legacy camera-level
  FPS cleanup, runtime creation, and frame processing
- invalid recovered-address rejection with last-known-good media preservation
- camera IP change with validated upstream replacement and stable downstream
  identities
- automatic two-camera address recovery across targeted retry scans, including stable ONVIF and
  unique-MAC matching, an initial recovery scan that misses rebooting cameras, bounded retries,
  stock go2rtc restarts, downstream client reconnection through unchanged URLs, distinguishable
  moved media within 45 seconds, resolution-change recovery, resolved offline and address-change
  incidents, persisted sources across a supervised child restart, and Frigate frame recovery with
  only the expected detection-dimension metadata update
- changed IP, MAC, and ONVIF identity producing a separate adoptable camera while
  retaining the old adopted camera offline
- camera credential rotation, failed repair preservation, and successful repair
- WebKit phone-viewport rendering with a stable dashboard action bar, 44px scan
  and add-camera targets, every camera action fully visible inside its card,
  downstream passwords masked in the modal, plaintext credentials preserved only
  for Copy, fixed-size sync spinner geometry, and specific sync failure details

Run from the repository root:

```console
python -m pip install -r e2e/requirements.txt
python -m playwright install webkit
python3 e2e/run.py
```

Measure the steady-state delay added by one go2rtc RTSP relay with matched
decoded H.264 frames:

```console
python3 e2e/latency.py
```

The benchmark runs equal low-buffer FFmpeg consumers against a direct camera
stream and the same stream through one additional go2rtc hop. It reports the
signed arrival-time difference for matching frames as median, p95, minimum,
and maximum. Run it on an otherwise idle host. It is intentionally not a hard
release gate because host scheduling and media-pipeline startup add timing
noise that is unrelated to CamAdmiral correctness. The
`Measure go2rtc relay latency` GitHub workflow provides the same benchmark on
Reefy's Linux runner and can be started manually after it reaches the default
branch.

Docker with Compose v2 and Playwright WebKit are the host dependencies. The
runner builds the current source, creates a private bridge network and
disposable volumes, and removes them when complete. It publishes only an
ephemeral loopback port for the browser check. It does not scan the host LAN,
mount the Docker socket into a container, or use host network capabilities.

Set `CAMADMIRAL_E2E_KEEP=1` to retain a failed lab for manual inspection. Remove
it afterward with:

```console
docker compose --project-name camadmiral-e2e --file e2e/compose.yaml \
  --profile moved --profile rotated --profile identity down --volumes --remove-orphans
```

Fast algorithm, parsing, storage, crypto, adapter, and HTTP-boundary tests stay
under `tests/`. They may use mocks to isolate a single behavior. Real synthetic
media and multi-process failure workflows belong here.

### Exact-source image publication

The publisher accepts an optional full `application_ref` commit for manual
dispatch. Its complete release gate must have succeeded, including the isolated
E2E job. Workflow-only maintenance does not change the application checkout or
reuse another application's qualification. Without an override, the workflow
continues to qualify its own commit.

The application checkout supplies VERSION, manifest validation and Docker build
context. Image version/revision labels and the runtime revision environment name
that exact source. Publication checks existing tags before writing an image,
never moves tags or overwrites existing version images, and creates a missing
version tag using the workflow token after successful publication. Retrying a
completed publication verifies matching version/source labels and retains the
existing image. Registry access, checksum and provenance errors fail closed.

`node .github/scripts/release-source.test.cjs` tests exact-source qualification,
required E2E evidence, missing tags, conflicting tags and non-404 lookup errors.
`python3 -m unittest discover -s tests -p test_release_image.py -v` tests immutable
publication, registry failure boundaries and verified transfer retries. Neither
test requires registry credentials or mutates a repository.

## Media memory regression

### Stalled snapshot cleanup

Run `python3 e2e/stalled_snapshot.py` on a disposable Docker host. A real RTSP
proxy initially forwards a synthetic 1080p camera, then drops media while still
answering RTSP control requests. After adoption, six batches of four concurrent
HTTP snapshots must fail within the deadline without retaining relay consumers,
decoder processes, or growing relay memory. Normal background health checks stay
enabled. Resuming media must produce a decodable JPEG at the same stream URL,
without restarting go2rtc. The lab uses the production 1 GiB / 192 PID limits.

This runs as a separate parallel job in the full release gate. Its artifacts in
`e2e-artifacts/stalled-snapshot/` include consumer IDs, process counts, relay RSS,
cgroup failure counters, workload timings, and logs. Unlike the successful-frame
workload below, it catches server-side snapshot work surviving client timeouts.

### Concurrent successful snapshots

Run `python3 e2e/memory_pressure.py` on a disposable Docker host. It adopts eight
synthetic 1080p RTSP cameras through the real HTTP API, then requests eight
concurrent JPEG snapshots per batch while ordinary health and thumbnail work stays
enabled. The separate `camadmiral-memory-e2e` lab retains a stricter 512 MiB RAM cap
and the shipped 192 PID limit, with no swap allowance. No allocation mocks or
forced kills are used. The full release gate runs this alongside the existing E2E job.

The default 12 batches must return 96 actual JPEG frames without OOM events or
container restarts. Samples record cgroup memory throughout the run, including
idle periods between batches. Late idle memory must remain within 32 MiB of the
post-warmup baseline, and FFmpeg snapshot processes must exit after the workload.
This checks bounded retention for this workload, not absence of every possible leak.
Evidence is saved under `e2e-artifacts/memory-pressure/`, including Docker events
that survive cgroup replacement on container restart.

Use `CAMADMIRAL_MEMORY_CYCLES=60` for a roughly ten-minute soak. To reproduce
the previous runtime envelope without changing application code, set
`CAMADMIRAL_E2E_MEMORY_LIMIT=256m`. The same healthy-behavior assertions remain in
effect, so an OOM reproduction fails the test rather than being counted as a pass.

## Recording continuity regression

Run `python3 e2e/recording_continuity.py` on a disposable Docker host. This
focused regression uses a separate `camadmiral-recording-e2e` Compose project,
but the same private subnets as the main lab. Do not run both labs together.

The test enables continuous recording, requires two cameras to save actual
recordings, removes the managed camera through CamAdmiral's HTTP API, and
performs the operator restart. It then requires the remaining camera's saved
recording timestamps to advance beyond the restart, with nonempty media files.
It tests healthy behavior rather than treating the known failure as success.

The override pins Frigate 0.17.2 and persists `/tmp/cache` across restarts.
The usual lab's tmpfs cache would erase pending segments during a container
restart and could hide this failure. No fake segments or application mocks
are injected. Whether this sequence reliably exposes the pending-segment race
must be established by running it; a passing run does not disprove that race.

Evidence is written to `e2e-artifacts/recording-continuity/`. Set
`CAMADMIRAL_E2E_KEEP=1` to retain the disposable lab after failure. To remove it:

```bash
docker compose -p camadmiral-recording-e2e \
  -f e2e/compose.yaml -f e2e/recording-compose.yaml \
  down --volumes --remove-orphans
```

The release gate runs this regression before the main isolated E2E lab.
The regression also verifies that the removed camera is hidden from the live
dashboard, has no capture processes after restart, survives full sync as a
disabled entry, and resumes saving recordings when selected again.

The first GitHub Actions reproduction confirmed the failure on unmodified
Frigate 0.17.2. Both synthetic cameras saved two recordings before removal.
After the managed camera was removed and Frigate restarted, the remaining
camera still processed 5.1 frames/sec, but its recording count stayed at two
throughout the 120-second observation window. The removed camera's pending
cache segment remained, and Frigate logged 25 recording-cache maintenance
errors naming that removed camera. The existing E2E suite passed in the same
workflow run. This is one confirmed reproduction, not a repeatability study.

The workaround retains the original camera key with the camera, recording,
and dashboard visibility disabled. The recording-continuity assertion is unchanged;
the test must now pass without modifying Frigate. CamAdmiral preserves overridden
settings in its database for re-selection, including inherited configuration values.

## Frigate import and takeover regression

`python3 e2e/frigate_import.py` runs the committed migration lab with real
Frigate 0.17.2, synthetic authenticated/open media, persistent recording cache,
and disposable volumes. The release gate runs it before the main lab and
uploads its evidence on success or failure. These labs share private subnets
and must not be launched together; the workflow preserves the existing parallel
jobs and runs the new lab within the established sequential lab job.

The fixture mixes a new camera, an existing CamAdmiral camera with a different
display name, authenticated Record/Detect sources, and disabled, offline, and
unsupported entries. The test exercises browser preview, cancellation,
selection, restart acknowledgement, takeover, repeat execution, full sync,
stream-role changes, application restarts, and restoration. It checks unchanged
Frigate keys, display names, masks, zones, detection FPS, recording settings,
groups, and untouched cameras. Real recordings are saved before and after
migration, historical playback is decoded, and synthetic event/review fixture
rows must survive. Unit/component tests in `tests/test_frigate_import.py` cover
source resolution, ambiguous matches, encryption/redaction, source validation
failure, stale previews, interrupted-save retry, and ownership boundaries.

Browser assertions require Select all above the first camera, checked/disabled
camera and conflict-review selections while running, visible spinner/progress
and current restart stage inside the viewport even at the action buttons,
and selection restoration after reopening the
dialog. The offline fixture produces partial success: the summary must report
three managed cameras and one failure, preserve completed selections, and retry
only the failed camera. Progress snapshots must exclude source credentials.

The external-reader case uses separate Record/Detect sources and the existing
decoded-frame consumer as an independent recorder. It first saves real footage
and event/review history, then places the independent recorder in the only
Record slot while Frigate Detect remains live. Failed import must preserve the
exact configuration and history, leave that reader decoding without reconnecting,
avoid adoption, and let an unrelated camera keep recording. The browser must
report configuration restoration without claiming that Record media recovered.
After releasing only the external fixture reader, retry must import both profiles,
save fresh recordings, and decode the original historical footage. Evidence,
including the restored-result and retry screenshots, remains in the same normal
`frigate-import-evidence` artifact. The unchanged application baseline must fail
the restored-result browser assertion after proving the connection contention.

The import target uses a loopback API port through a lab-only HTTP proxy. After
real Frigate accepts a restart, the proxy drops its reply and makes the API
unavailable for twelve seconds. Batch import must wait for the expected running
inputs and capture, then continue with the remaining cameras. Explicit restore
must recover from a truncated response body, and interrupted-job retry covers
an empty successful HTTP response. The retained proxy counters prove the fault
injections occurred; `result.json` records import and restore recovery. Component
tests also reject explicit restart failures and require restoration if capture
cannot be verified after an uncertain reply.

The operator fixture also passes through a synthetic RTSP server with one
playback slot. Real Frigate occupies it before import; a second reader must be
rejected while existing video and recordings remain healthy. The same committed
lab verifies a journaled release and takeover, rejected media after release with
exact configuration restoration and no adoption, and process loss during the
released-reader window followed by automatic startup restoration. Fresh
recordings are required for every selected camera, in addition to historical
playback and event/review preservation. The result artifact retains session-cap
and denial counters and each recovery outcome. The fixture is not used by other
labs unless its session-cap environment option is explicitly enabled.

Evidence is retained in `e2e-artifacts/frigate-import/`: `result.json` includes
source revision, historical recording identities, event/review snapshots, and
playback results; `transcript.log` retains the lab output and container logs;
browser screenshots show only synthetic data. Set `CAMADMIRAL_E2E_KEEP=1` to
retain a failed lab. Cleanup uses the same three Compose files with project
`camadmiral-frigate-import` and `down --volumes --remove-orphans`.

The import fixture also injects a deterministic stalled-media fault. The test
restarts CamAdmiral while an import is probing that source, requires the durable
job to become retryable with Frigate unchanged, resumes media, and retries the
same journal without creating duplicate cameras. This exercises process-crash
recovery through container and HTTP boundaries rather than an in-process mock.

After takeover, the authenticated synthetic source moves to a new private
address under the same DNS name and emits a different frame size. The test must
decode that new size through Frigate's recording alias while preserving camera
and stream IDs, downstream URLs, Frigate display name, and detection tuning.
The browser also exercises explicit acceptance of existing CamAdmiral settings
when imported credentials differ, and leaves ambiguous profile matches alone.

## Imported camera physical identity and DHCP recovery

`python3 e2e/frigate_identity.py` runs a separate disposable lab in the existing
release gate's **Imported camera address recovery** job. It uses its own subnet,
Compose project and source-specific image, and runs alongside the established
parallel jobs. The job honors the existing GitHub-hosted runner option. Its
shared-runner concurrency group prevents overlapping copies of this one lab.

The browser imports two Frigate cameras with literal-IP Record/Detect sources
on one synthetic ONVIF device. Import must learn a stable physical identity
without merging the logical channels. Stopping the device and starting it at
another address models a power/DHCP event. Normal targeted discovery and media
recovery must follow it without a forced source edit, preserving all camera and
stream IDs, credentials, paths, roles, downstream URLs, Frigate keys, names,
groups and tuning. Both channels must save fresh recordings; pre-import footage
must still decode and synthetic event/review rows must remain unchanged.

A foreign device then takes the old address. Restart must retain the correct
route, and explicitly attempting to bind the foreign UUID must fail. Removing
only saved links while retaining prior identity observations models an upgrade;
bounded background enrichment must restore them and follow another address
change. Removing one camera's link and observations models an unanchored legacy
import: it must not guess from an IP while the other channel recovers. The
browser identifies the current device, reviews its UUID/MAC and confirms it.
Identification alone and a changed confirmation cannot bind. Recovery validates
video separately and retains the original logical IDs/history.

Unit/component cases in `tests/test_camera_identity.py` cover missing/ambiguous
identity, duplicate UUID observations, recycled MAC with a different UUID,
disabled cameras, failed media validation, discovery projection and deduplicated
physical recovery requests for separate channels. Evidence is uploaded on
success or failure as `frigate-identity-evidence`: source/image provenance,
`result.json`, browser screenshots and container transcript. The identical
regression must complete import on the unchanged application, simulate the DHCP
move, and fail because both logical channels cannot recover to the new address.
The initial identity measurement and final saved source hosts remain in the
machine-readable artifact, including on that expected failure.

Playback probe JSON is captured from stdout alone. Decoder diagnostics on
stderr remain in the normal transcript, and nonzero command exits still fail
the lab. `tests/test_e2e_command_output.py` reproduces a diagnostic arriving
between JSON writes, checks rejected commands and malformed stdout, and runs
in the established Actions unit/component step. Playback decoding, moved-frame
dimensions and recording/history assertions remain mandatory.

Run the complete default-parallel gate with the established workflow:

```sh
gh workflow run release-gate.yml --repo reefyai/reefy-camadmiral \
  --ref <review-branch> -f github_hosted=true -f force_full=true
```

## Parallel labs on shared self-hosted runners

Media workflows use the general runner pool. Each Docker job runs in an
ephemeral Ubuntu job container with its own Docker daemon, Unix socket,
storage and empty registry credentials. Fixed synthetic camera subnets and
localhost access therefore remain private to each job, even when workers
share a physical host. Forks retain the GitHub-hosted routing boundary.

The local Docker-lab action checks real cgroup v2 memory and PID support before
tests start. Its post step checks daemon ownership before deleting only that
job's disposable resources. No parent Docker cleanup, runner relabeling,
firmware cache changes or suite serialization is used. The normal
`docker-lab-<job>` artifact retains source revision, daemon fingerprint,
readiness and startup logs; fingerprints must differ across concurrent jobs.
`tests/test_ci_docker.py` covers separate contexts, empty credentials and
refusal to clean a foreign job, path or daemon. Existing media, latency,
history, recovery and resource assertions still run unchanged.
Docker-lab helper, action and workflow changes automatically require the full
parallel PR gate; helper/action changes also trigger the relay benchmark.
Readiness launches a container and verifies its actual memory and PID limits,
in addition to checking controller support.

## Receive-only RTSP compatibility regression

Run `python3 e2e/passive_rtsp.py` on a disposable Docker host after fetching the
repository history. The release gate runs this as an independent parallel job in
a private Docker daemon; it does not change the other labs' execution policy.

The same black-box media check runs against unmodified source
`28ee79068ea25017fe670bc9a68808d0528aea5c` and the candidate. Both images are
built from their exact source. A synthetic camera provides generated H.264 video
and a PCMU microphone tone. If asked for ONVIF backchannel, it advertises an
additional receive-only audio track, then returns an incomplete SETUP response.
Direct FFmpeg preflight must work before the baseline is considered reproduced.
The baseline must fail real A/V recording with observed broken audio setup;
unrelated infrastructure failures do not count as a reproduction.

The candidate must decode at least 50 video frames and audible microphone samples
from each recording, share one upstream playback session between two readers,
and retain camera IDs, role bindings, downstream URLs and authentication across
an app restart. An ordinary camera must still supply video and microphone audio.
Wrong downstream credentials and genuinely missing video must fail, and restoring
media must recover without changing the camera's identity.

`e2e-artifacts/passive-rtsp/evidence.json` records source commits, built image IDs,
baseline/fixed outcomes and protocol counters. Driver and container logs are
uploaded with the evidence. The unit regression was first run against unchanged
runtime source: 31 tests passed and the two relay-policy assertions failed.
After the fix, all 33 media tests passed. Full E2E results belong to the exact
release-gate run and its retained artifacts.

The imported-identity playback test also isolates the selected recording from
overlapping rows. Frigate's pinned clip API concatenates all matching rows,
which can mix old and new codec headers during a resolution change even when
the requested endpoints are inside the selected row. Synthetic SQL-selection
tests reproduce that helper defect and verify exclusive intervals. Complete
post-checkpoint segments, decoded frames, exact dimensions, source identity
and historical-data assertions remain required.

Committed camera address changes now also invalidate the imported camera's owned
Frigate runtime aliases once. Its stable source URLs and operator configuration
are retained, while cached RTSP codec parameters are discarded. A durable internal
address-event revision prevents repeated reconnects and allows failed API calls
to retry. Tentative recovery, disabled or unselected cameras, and operator source
conflicts do not trigger this refresh. Ambiguous replacement still attempts every
owned source and retains the revision for retry. Unit coverage reproduces the missing refresh on unchanged
runtime source; the existing multi-channel identity lab keeps exact dimension,
decoded video and history preservation assertions and retains selected synthetic
recording files as evidence.

After a control-service or source revision changes, healthy imported readers
acknowledge it without an OFF/ON cycle. Stalled readers have a persisted budget
of two targeted recovery attempts, separated by a five-minute cooldown. Failed
controls require operator action; background recovery never dispatches a shared
Frigate restart. Owned-pause resume retries use a separate persisted bound.

The real-Frigate history scenario models an explicit operator restart when
camera controls fail and proves no automatic restart preceded it. The grouped
source-reconnect scenarios require zero automatic restarts for both runtime
alias deletion faults, while retaining fresh source-generation acknowledgement,
no-loop checks, historical metadata, and decoded old/fresh recordings. Accepted
user-initiated import/restore journals still recover without duplicate restarts.
The identity lab keeps its repeated restart and complete-recording assertions.

A relay definition update does not disconnect existing go2rtc consumers. Imported
recovery therefore uses Frigate runtime camera controls to stop capture, replaces
only owned aliases using delete/recreate, then resumes capture and waits for it to report
online. A missing go2rtc YAML entry is normalized to the owned source and deletion
is retried once within the same pause; other errors remain failures. No
Frigate YAML or history is rewritten. An encrypted pending-resume journal is
saved before pausing, cleared only after verified resume, and retried after a
crash or unavailable response. Operator runtime pauses remain paused.

If per-camera capture control cannot stop or resume, recovery may restart the
connected Frigate instance once. This interrupts all of that instance's cameras;
the behavior was explicitly approved. The fallback checks for unrelated runtime
control overrides before dispatch, confirms a new service start identity, verifies
active capture and record readers, and requires unchanged saved configuration.
A durable encrypted journal verifies uncertain restart replies without issuing a
second restart. Recovery marks all owned channels together after verified restart.
Shared media updates and downstream recovery are serialized to prevent a second
relay reset from invalidating newly reconnected readers.

Known offline Record or Detect roles defer reader refresh until video returns;
an unavailable source must not trigger a whole-target restart or commit recovery.

The identity recording checkpoint waits for both imported readers to commit the
current address revision and, after a restart, a new shared runtime generation.
Pending capture/resume or target restart journals cannot count as ready. This
prevents selecting an in-flight segment created before the second reader was
reconnected. Actual old/new decoding, exact dimensions, complete post-checkpoint
recordings and history preservation remain required. Older baseline runtime
without these journals retains the original black-box media assertions.

After its first successful targeted recovery, the identity lab makes only the
Frigate WebSocket control location return HTTP 503. Live RTSP and the HTTP APIs
remain available. The next relay restart must use the real whole-instance
fallback, with a changed Frigate service start identity, completed reader journals,
new decodable recordings, exact source dimensions and unchanged historical data.
This deterministic negative case does not rely on a timing-dependent stop hang.


## Authenticated direct-input import regression

`FRIGATE_TEST_VERSION=0.17.2 python3 e2e/frigate_direct_auth.py` and
`FRIGATE_TEST_VERSION=0.18.2 python3 e2e/frigate_direct_auth.py` use the existing
isolated Docker lab with real Frigate, a credential-protected synthetic RTSP
camera, direct Record/Detect inputs, and disposable persistent volumes. The
release gate runs both versions in separate parallel jobs and retains
`direct-auth-import-<version>` artifacts on success or failure.

The preflight requires masked `/api/config` input credentials, unmasked admin
`raw_paths`, successful camera authentication with the fixture password, and
rejection with a wrong password. The wrong-password import must fail without
changing saved configuration or adopting a camera. The valid direct-input import
must succeed, retain roles and unrelated camera settings/groups, preserve
recording/event/review history, decode both historical and fresh full-resolution
playback, and keep stable identities on repeat import. Artifacts include exact
source/application-tree and image provenance, JSON results, logs, and selected
synthetic playback files. No real device data is used.

The direct-input driver also boots the unchanged baseline application first,
reproduces its real authentication failure, then upgrades the application while
keeping its database and the existing failed job ID. Retrying that exact job
without a new preview must recover credentials from the guarded admin paths.
The fixed application must still reject genuinely incorrect credentials. This
models the browser reconnecting to a failed job after an application upgrade.

Both versions also save a new literal-path camera with restart pending. Its
runtime API entry must still be absent, while its trusted saved configuration
remains available and the import preview must accept it without leaking
credentials.

## Transient image-transfer failures

The private CI Docker wrapper prefetches missing images for the selected Compose
services before startup. It reuses the Reefy CI ISP-transfer policy: at most six
pulls, 90 seconds per attempt, and 5/10/15/20/25-second backoffs. Docker's TLS and
layer verification stay enabled. Access, missing-image, certificate-trust and disk
errors fail immediately. Existing verified or locally built images are retained.
Only image acquisition is retried; lab startup and assertions still execute once.
The wrapper retains the job's private daemon and credential route and never
uses the shared host engine. Synthetic retry regressions are registered in
`tests/test_ci_image_retry.py`.


## Single-input role normalization regression

The grouped-import and slow-restart fixtures save one input with Detect only and
another with Record only. Both real Frigate versions add the missing role at
runtime. The labs require successful shared handoff, explicit Record and Detect
readers, original-setting restoration, preserved history and decoded recordings.
Run the established parallel matrix with `release-gate.yml` and `batch_only=true`,
or the complete gate for release qualification.

Baseline test source `3c5ead5fee4cab329661d104c0fc3772f765c8c5` retains the unchanged
application tree. Run 42815857222, artifact `batch-batch-0.18.2`, reproduces
`source_unavailable` before adoption with unchanged original settings. The first
partial fix passed that check but run 42816263915 reproduced
`capture_verification_failed`: its Detect-only input did not consume the managed
Record alias. `tests/test_import_input_roles.py` also reproduces that conversion
failure before the fix, including audio preservation. Final validation must use
the same committed fixtures against the complete fix. Results and Docker image
provenance are retained in each matrix job's normal artifacts.


The isolated jobs also reuse Reefy's existing Google Docker Hub cache policy.
Their Ubuntu 24.04 job image is pinned to the same manifest digest previously
pulled from Docker Hub. Only each job's disposable Docker daemon gets the HTTPS
registry-mirror setting; no runner host daemon configuration changes. This avoids
Docker Hub throttling while retaining parallelism and the resource-limit gate.


The application in run 42820632922 also reproduced a
previously timing-sensitive address-recovery failure: one unavailable unanchored
source triggered downstream recovery while holding the media lock, delaying its
independent identity correction. The existing identity lab's 240-second recovery
baseline is retained. Reader preflight now requires fresh upstream video before
pausing capture or entering restart fallback, leaving its revision pending when
source video or snapshot capacity is unavailable. Unit coverage verifies deferred
retry, healthy peers, disabled recording and credential-free fallback diagnostics.


## Database lifetime during concurrent requests

The unchanged candidate `7d9e8e9f49efe0c1cbb5c4b571857cd86eb9f43d` failed the
existing authenticated-import lab in run 42829838994 with a SQLite locked read and
an import rollback. The repository opens a short connection per operation.
SQLite documents an exclusive cleanup window when the last WAL connection closes:
https://www.sqlite.org/wal.html#sometimes_queries_return_sqlite_busy_in_wal_mode

The supervisor now retains one idle connection until all child processes stop.
Worker transactions remain independent and keep the existing timeout. The real
SQLite lifecycle regression fails on the prior supervisor and verifies concurrent
reads, writer exclusion, clean shutdown and database integrity with the fix.
The existing real import/history and upgrade scenarios remain the final E2E gate;
no lock error is treated as a successful import or hidden by retrying assertions.

## Prepared CI tools

Trusted CI jobs use a digest-pinned `ghcr.io/reefyai/camadmiral-ci` image. It
contains the existing Ubuntu base, Docker clients and daemon, Node, Python 3.13.18,
the exact runtime and E2E Python requirements, and Playwright WebKit with its
system dependencies. Every job checks the dependency hashes and installed
Python/browser files before starting its own empty private Docker daemon.
The isolation, resource checks, test scenarios and parallel execution stay
the same. No shared host Docker socket or writable test state is reused.

After changing either requirements file, rebuild with the `Build prepared CI
tools` workflow, verify `e2e/prepared_tools.py` passes against the resulting
image, and update the workflow digest pins together with their policy check
in `tests/test_ci_docker.py`. Qualify the resulting source with the complete
release gate. Dependency mismatch fails before tests instead of silently
falling back to network installation.

The image builder uses bounded package acquisition. Only index and package
downloads are retried after transient transfer failures; package configuration
runs once. Certificate, signature, authentication and disk failures stop
immediately. Reproduce the transfer failure boundaries with:

```console
python -m unittest discover -s tests -p 'test_ci_*.py' -v
```

The acquisition wrapper also prefetches literal Dockerfile `FROM` images for
selected Compose build services through the same job-private Docker route and
bounded image-pull policy. Internal build stages, `scratch` and unresolved build
arguments stay with BuildKit. The build, application startup and assertions each
execute once; only external image acquisition can retry.

The real base-layer failure is retained in relay benchmark run 42865738488.
Test-only baseline `aa4c0f4` reproduces two failures with:

```console
python -m unittest discover -s tests -p test_ci_image_retry.py -v
```

The fixed helper passes the same ten checks, including the existing finite
retry budget, certificate/authentication rejection, cache reuse and private
endpoint checks. Full release qualification retains the real media scenarios.

### Frigate audio policy regression

Run `python3 e2e/frigate_audio.py` in the normal isolated Docker lab. The release
gate runs it in parallel with the existing scenarios against Frigate 0.17.2 and
0.18.2. It imports a synthetic H264/PCMU source on the pinned unmodified baseline
and candidate, checks the baseline retains unwanted audio, and requires the
candidate's default export to contain only video. It decodes frames, switches
back to preservation and reads actual microphone samples, then restores video
only without restarting Frigate or changing camera IDs, URLs, masks or tuning.
Invalid settings and configuration preview are checked too. Native logs,
application/image provenance and machine-readable results remain under
`e2e-artifacts/frigate-audio/`. Existing live browser sessions must reconnect;
real browser playback is a separate dev acceptance check.

The audio-policy fixture advertises a PCMU microphone while suppressing its RTP
packets, reproducing the empty-track source condition. Audio packets are enabled
only for the preservation check, then suppressed again. Other scenarios using the
same proxy retain their normal audio. The saved policy is rechecked after an app
restart; no recorder restart is allowed during policy changes.

The empty-audio fixture reads audio track identities from SDP and their actual
RTP/RTCP channel pairs from successful SETUP responses. It assumes neither
track order nor RTP payload numbers. Its focused regression covers both media
orders, static/dynamic microphone payloads, relative/absolute track controls,
channel allocation, failed SETUP and UDP responses:
`python -m unittest tests.test_e2e_audio_fixture -v`. The former channel-number
predicate could mute H.264 when audio received the first channel pair. A
payload-number shortcut was also rejected because the relay may remap PCMU.
The real-media scenario retains all capture, decode and preservation checks
and readiness limits.

## Offline-source retained connection regression

Run `python3 e2e/rtsp_retention.py` in the normal isolated Docker lab, or dispatch
`memory-pressure.yml` with `retention_only=true` for the focused regression.
The reusable `rtsp-retention.yml` runs alongside all existing full-release E2E
jobs. The ordinary standalone snapshot-memory job remains available and runs
by default. The real packaged relay is tested, using synthetic network addresses
and generated media only. No live device or fleet data is used.

The test completes 120 healthy RTSP requests, then three waves of 120 clients
that disconnect after 150 ms while an upstream address stays unreachable. Each
wave allows ten seconds idle, requires healthy companion video to decode, and
records goroutines, descriptors, cgroup memory, OOM counters and active readers.
Each offline sample must stay less than 32 goroutines/descriptors above the
healthy baseline. The source must then recover and decode five actual frames
without a relay restart or configuration change, followed by another outage.
The final assertion covers the repeated outage too. The scenario preserves
configuration hashes and process start identity, and requires zero OOM kills.
Normal artifacts contain machine-readable evidence and workload/container logs.

The regular regression against the unchanged v1.9.14 binary failed as intended:
[baseline run 43428717446](https://github.com/reefyai/reefy-camadmiral/actions/runs/43428717446),
test source `57e9704bf3a12f84941092c3a3f8e0c862976695`, upstream source
`b5948cfb25404cc5cb37b166ecaa2dca20b11d4b`, binary SHA-256
`32d616af226bd731678ffde328b94cfb94e30339bfefc469cfb76323144615a6`.

| Phase | Goroutines | Descriptors |
| --- | ---: | ---: |
| Healthy requests | 6 | 7 |
| Offline wave 1 | 121 | 122 |
| Offline wave 2 | 234 | 235 |
| Offline wave 3 | 347 | 348 |
| Address recovered | 6 | 7 |
| Repeated outage | 124 | 125 |

All 120 clients in each offline wave had already timed out. Active consumers
reported zero, despite hundreds of retained handlers. Both the healthy companion
and the recovered source decoded video. The desired bounded-resource assertion
was false, and the regular test exited with failure. Earlier stack diagnosis
([run 43421810312](https://github.com/reefyai/reefy-camadmiral/actions/runs/43421810312))
identified callers serialized behind a slow network dial, rather than a mutex
permanently locked. A stock stack dump was obtained only in that disposable lab.

The source-pinned patch in `third_party/go2rtc/` adds bounded setup admission,
including cleanup, and shares failed initial dials with a short cooldown.
It does not add per-request waiting goroutines, background timers, public API
fields or configuration migration. See its README for exact build inputs and
limitations. Race-enabled Go tests exercise concurrent admission, failed-request
cleanup, retry expiry and source changes. Full existing CamAdmiral E2E gates
continue to cover persistent identities, recorder history and recovery behavior.

Fixed-run provenance and deployment evidence are recorded in the PR validation
notes after qualification. A passing synthetic test establishes bounded resources
for this reproduced failure mode; live long-term monitoring remains necessary
for other possible growth mechanisms.

## Owned runtime-pause recovery after a native restart

`python3 e2e/frigate_runtime_resume.py` runs in the regular isolated Docker lab
against real Frigate. `FRIGATE_TEST_VERSION` selects 0.17.2 or 0.18.2; the full
release gate runs both in parallel. A focused Actions diagnosis uses
`release-gate.yml` with `resume_only=true`; it cannot satisfy release publication
because the full isolated UI gate is skipped. Normal supervisor behavior,
background health checks, parallelism and readiness limits remain enabled.

The mounted E2E-only control module loses an acknowledgement after the server
accepts an owned runtime pause. It then allows the existing native restart
fallback and leaves that owned camera OFF. Frigate 0.18 must retain the override
natively; the compatibility fixture reapplies the same condition on versions
that discard it. No production route, configuration flag or schema is added.
The faulty application waits for capture before resuming this owned pause.

The unchanged recovery source at
`880c4636e528ad5677e3eb503b7944cbde2edb47` reproduced the problem in
[baseline run 43436605200](https://github.com/reefyai/reefy-camadmiral/actions/runs/43436605200).
The 0.18.2 job failed with `OWNED_RUNTIME_PAUSE_NOT_RESUMED`: exactly one
native restart, runtime enabled=false, zero capture FPS, unchanged saved config,
and both resume/restart journals still pending. The operator-pause negative
control passed. Separate codified unit cases reproduce both first-call and
already-restarted journal recovery failures; a saved operator disable stays
protected. Exact source, phases, journals and logs are retained as normal
machine-readable Actions artifacts.

Fixed acceptance requires owned capture to resume before verification, only
one Frigate restart, cleared journals after capture/record-reader verification,
unchanged saved configuration and persistent camera/stream identities. It also
terminates the disposable control process after the accepted native restart,
restarts the existing app with its original volume, and requires automatic
resume without a second Frigate restart. An intentionally paused operator peer
must block global restart and remain paused. A saved-disabled peer stays OFF.
Historical and fresh recordings must retain their rows and decode real frames.

Upstream 0.18 runtime overrides are intentionally persisted separately from YAML:
[Frigate runtime state implementation](https://github.com/blakeblackshear/frigate/blob/v0.18.2/frigate/comms/runtime_state.py).
The fix resumes only owned, selected, enabled camera pauses recorded in the
existing recovery journal, after checking source ownership and configuration
hashes. Uncertain ON acknowledgements keep the journal for verification/retry,
without dispatching another restart. Completion still requires the existing
capture and record-reader checks. Runtime pause/restore diagnostics omit source
URLs and credentials.


Cold Docker pulls retain the existing 615-second total acquisition budget and
six-attempt transport limit. Each attempt may use up to five minutes within that
budget so a healthy multi-GB layer write/extraction is not canceled every 90
seconds under parallel disk load. Access, trust, manifest, and disk-space errors
still fail immediately. Builds, startup mutations, readiness, and test assertions
execute once. Unit coverage reproduces the old deadline failure with a 150-second
healthy acquisition, verifies one successful attempt, and bounds cumulative waits.


Regular periodic reconciliation and Repair sync explicitly deny recorder restart
permission. The reconciliation function defaults to denying it too. Only the
user-triggered Sync cameras job opts in, with its possible recording interruption
shown before the action; import/restore keep their explicit restart confirmation.
Tests cover repeated unconfirmed Frigate 0.17 second-camera reconciliation, Repair
sync with that topology, and both background/user job permission boundaries.


Passive reader recovery now verifies a complete retained recording segment whose
start is after the observed relay/address/source revision. Positive camera FPS
and go2rtc byte counters alone cannot acknowledge a recorder stuck on an older
RTP timeline. Continuous recording gets a 30-second grace window before the
existing bounded camera recovery; quiet event/motion retention does not trigger
a pause merely because no segment was retained. Stale/future/empty metadata does
not count. Revisions remain pending until output verifies, and successful output
does not replenish the persisted recovery budget. The identity lab still requires
complete fresh segments and decoded old/new playback; those assertions are unchanged.

The explicit github_hosted fallback now reaches every synthetic Linux job and
publication job, including audio, runtime pause and offline retention. All tests,
real cgroup memory/PID enforcement, resource budgets and parallel execution are
unchanged. This avoids BigBird's physically exhausted thin pool without deleting
its backups or changing storage mappings. Default runner selection stays unchanged.

Passive health also compares hashes of advertised video codec parameter sets from
the active upstream with Frigate's cached relay SDP. Payload numbers, parameter
ordering, transport addresses, credentials and equivalent base64 padding do not
create false mismatches. A known stale SPS/PPS/VPS cannot be acknowledged merely
because bytes and FPS remain positive. The DNS test still decodes the exact moved
resolution, and the identity test still requires complete new recordings and real
old/new playback. When bounded automatic recovery asks for manual action, these
fixtures model an explicit operator restart, assert no background restart preceded
it, and retain the original automatic readiness budgets and data assertions.

### ONVIF PTZ browser regression

Run `python3 e2e/run.py` with the standard lab prerequisites. After baseline
adoption, WebKit drives the live controls against the real app and the
main ONVIF camera. The fixture exposes state and outage controls on a
random loopback port. A loopback forwarder supplies the synthetic lab login
on WebKit live WebSocket upgrades. No app responses are intercepted in this scenario.

The test compares movement, renewal, Stop, zoom, preset creation, duplicate
rejection and recall with camera state. It drops ONVIF while RTSP continues,
checks camera-side motion expiry and a failed discovery retry, then requires
automatic recovery and a new successful movement. The gate log records
`ONVIF PTZ browser E2E passed` with the synthetic camera event trace.
Position is simulated numerically. The video pixels do not move.

The advertised PTZ address returns unrelated SOAP with HTTP 200. The
working fallback accepts only the main profile. Both video profiles share
one video source. Run the endpoint and channel checks separately with
`python3 -m unittest tests.test_app.PtzApiTests tests.test_onvif_client.OnvifPtzClientTests`.
The imported camera test reverses the channels and requires Move, Stop
and Go to reject missing or ambiguous matches without changing stored streams.

### Live stream selection

Run `python3 e2e/run.py`. In the ONVIF browser scenario WebKit selects
each of three real relay streams, including an auxiliary profile with
no recording or detection binding. It checks binary frames on each socket,
Stop on the previous profile, PTZ on the new profile, per-camera persistence,
Auto, fullscreen, single-stream hiding, mobile and desktop layout, and
unchanged role assignments. Look for `Live stream selector E2E passed`.
Run `python3 -m unittest tests.test_app tests.test_storage tests.test_ui`
for the corresponding routing, selection and isolation cases.

### Typed ONVIF discovery

Run `python3 e2e/run.py` in the standard Docker lab. The multi-subnet
scenario includes a camera that receives only unicast, faults on generic
probes and answers typed probes. The full scan must produce one camera,
preserve its RTSP service and resolve all three media profiles through ONVIF.
A separate RTSP-only camera must stay RTSP-only.

The [baseline run](https://github.com/reefyai/reefy-camadmiral/actions/runs/51706197410)
on `91623dc2dfa84bb27f332a2622c9f31249e0b5ed` reproduced the missing
service with the application code from `2966e228d8b2e7995b2daa2e668ec4a38ca0abd9`.
Look for `typed-unicast discovery passed` and the JSON profile list in
the fixed run. Run `python3 -m unittest tests.test_discovery` for the
target selection, sender filtering and RTSP preservation cases.

### Saved cameras across incomplete scans

The standard lab runs `python3 -m e2e.saved_cameras` before starting the
Docker services. Run it separately with the application and E2E requirements
and Playwright WebKit installed. It seeds a temporary SQLite repository and
serves the real dashboard and discovery response to an isolated browser.
An empty scan, partial rediscovery and a second empty scan must each show
every adoption exactly once. The test checks healthy, offline and disabled
badges, the status filters and preservation of the complete saved adoption map.
