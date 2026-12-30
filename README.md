# CamAdmiral

CamAdmiral discovers ONVIF and RTSP cameras, connects directly to RTSP sources that cannot be
discovered, validates their streams, and exposes stable downstream streams for consumers such
as Frigate.

![CamAdmiral solution architecture](docs/images/camadmiral-solution.png)

## Why CamAdmiral?

- **Stable camera URLs.** Cameras on a local network can receive new IP addresses.
  CamAdmiral tracks adopted cameras by ONVIF identity or a unique MAC and keeps their downstream
  URLs stable, so consumers do not need reconfiguration after an IP change.
- **Shared camera connections.** CamAdmiral shares one upstream connection per camera
  stream across all consumers, reducing load on slow links such as Wi-Fi and on cameras
  with limited client capacity.
- **Health monitoring and alerts.** CamAdmiral monitors video availability, retains an
  availability history, and sends Telegram notifications when a camera goes offline or
  recovers.

![CamAdmiral camera dashboard](docs/images/camadmiral-dashboard.png)

## Discover and adopt cameras

See [Camera compatibility](docs/camera-compatibility.md) for tested models, setup steps,
ONVIF discovery issues and PTZ limitations.

CamAdmiral scans the local network for ONVIF and RTSP cameras. It includes an embedded,
independently maintained compatibility database of RTSP URL paths sourced from public
first-party vendor documentation. This lets CamAdmiral automatically try a bounded set of
likely stream paths after the operator supplies the camera username and password.

### How network discovery works

The **Scan network** dialog lists every connected private IPv4 LAN. An operator can exclude
detected subnets, add private routed CIDRs, and save that selection for future scans. Custom
CIDRs are limited to 1,024 usable hosts.

For directly connected networks, ONVIF discovery sends multicast WS-Discovery probes for
multiple dialects to `239.255.255.250:3702` and follows with bounded unicast probes. Multicast
is sent separately through each selected local interface. It normally cannot cross a router
or VLAN boundary, so custom routed CIDRs use unicast ONVIF probes only. RTSP discovery probes
ports `554` and `8554` and accepts only valid RTSP responses. The protocols and selected
subnets run concurrently and do not try camera credentials.

On LANs up to 1,024 hosts, unicast ONVIF and RTSP probes cover every address. Larger LANs
use ONVIF multicast plus addresses already learned in the host ARP table, avoiding an
unbounded sweep. Results are merged by IP and MAC. Adopted cameras are retained when absent,
marked offline, and recovered after IP changes using ONVIF identity or a unique MAC.

Timestamped protocol logs are available in the collapsed technical-log section of the scan
dialog. Per-subnet status shows which networks are queued, scanning, complete, or unavailable.

![CamAdmiral ONVIF and RTSP network scan details](docs/images/camadmiral-network-scan.png)

**Camera not detected?** If you identify the cause, please open a PR with the fix and a
regression test.

### Camera adoption

To make a camera managed by CamAdmiral, select **Adopt** and provide credentials for the
camera. CamAdmiral validates the credentials and streams before storing them. ONVIF cameras
provide their media profiles directly; RTSP-only cameras use the compatibility database or
an exact RTSP URL.

CamAdmiral does not change the camera configuration. It only reads camera capabilities and
consumes its media streams.

![CamAdmiral camera adoption dialog](docs/images/camadmiral-adopt-camera.png)

### Add an RTSP camera manually

CamAdmiral can add a camera directly from an RTSP URL when it cannot be discovered on the network.
Enter a camera name, RTSP URL, and optional credentials. You can also add a second stream for the
same camera. CamAdmiral validates the streams and provides stable downstream URLs for Frigate and
other consumers.

![CamAdmiral manual RTSP camera form](docs/images/camadmiral-add-rtsp-camera.png)

## Live view

Open a camera's live view directly from the dashboard to confirm its framing without leaving
CamAdmiral. The browser consumes CamAdmiral's managed downstream instead of opening another
connection to the camera. Use **Stream** below the video to choose an enabled stream
or keep **Auto**. Your browser remembers the choice per camera without changing recording
or detection settings.

Live view supports pan, tilt and zoom (PTZ) on compatible ONVIF cameras.

![Desktop Live view with direction arrows, Stop, Zoom and preset controls over a simulated front entrance feed](docs/images/camadmiral-live-view.png)

## Stable downstream streams

CamAdmiral validates each source, reports its codec, resolution, frame rate, and health, then
exposes stable RTSP URLs for record and detection consumers. Camera credentials and source
paths remain hidden unless an operator explicitly reveals them. Downstream credentials in
the screenshot are intentionally masked.

![CamAdmiral validated downstream streams](docs/images/camadmiral-downstream-streams.png)

### Camera IP address changes

CamAdmiral lets Frigate and other apps continue using the same stable RTSP URLs when a camera's
IP address changes. It automatically recognizes the camera at its new address, reconnects its
streams, and records the change in the camera's identity history. Cameras are tracked by their
ONVIF identity or, when needed, a unique MAC address.

![CamAdmiral camera identity history after address changes](docs/images/camadmiral-identity-history.png)

In the example above, the camera moved through three IP addresses. CamAdmiral restored its streams
after each change, while Frigate and other consumers kept the same RTSP URLs and reconnected
automatically after a brief interruption.

This identity-based address recovery applies to cameras adopted through network discovery. Direct
RTSP cameras use the exact IP address or DNS hostname supplied by the operator as described above.

## Latency

Managed camera connections explicitly disable ONVIF audio backchannel negotiation.
Video and ordinary camera microphone audio remain available. Implicit two-way talkback
is not enabled: a camera's broken speaker-channel setup must not interrupt recording
or detection. This policy applies to new and existing cameras, including address
recovery and restored configuration. Stable downstream URLs and stored camera data
do not change; upgrading reconnects the relay sessions.

CamAdmiral relays RTSP video through go2rtc without transcoding. One additional relay hop
measured `0.04-0.17 ms` median and `0.21-0.47 ms` p95 on an uncongested Linux host,
consistent with go2rtc's [“zero-delay” design](https://github.com/AlexxIT/go2rtc/blob/v1.9.14/README.md#L14-L23).

## Availability timeline

Each camera includes a seven-day availability timeline. Red blocks show periods when the
camera was offline.

![CamAdmiral camera availability timeline showing offline periods](docs/images/camadmiral-availability-timeline.png)

## Works on any device

CamAdmiral is a responsive web UI that works in a browser on laptops, tablets, and
phones. No separate mobile app is required.

<p align="center">
  <img src="docs/images/camadmiral-mobile-web-ui.png" alt="CamAdmiral responsive web UI on a phone" width="420">
</p>

## Run with Docker

### Quick start

On a Linux system with Docker, run:

```console
./start-camadmiral.sh
```

The script pulls the latest image, creates the data volume, generates missing secrets, and
starts one hardened container. It never replaces existing secrets or persistent data. The
URL, admin credentials, and consumer API token are printed after startup. Secrets remain
inside the `camadmiral-data` volume.

The default container memory limit is 1 GiB, allowing room for concurrent video
snapshots and background thumbnails. This is a ceiling, not memory reserved at startup;
larger camera fleets or heavier media workloads may need a higher limit.
Snapshot conversion uses bounded FFmpeg thread counts so concurrent conversions do
not each create a thread pool sized to every CPU on the host.
Snapshots wait up to 30 seconds for a decoded frame (configurable with
`CAMADMIRAL_SNAPSHOT_TIMEOUT`). Background checks run in a bounded worker pool,
so slow snapshots do not block active-stream monitoring. Selected streams are
checked independently: a failed thumbnail does not mark another stream offline.

Authentication errors are retried automatically after one minute, then five,
fifteen, and thirty minutes, with subsequent attempts every thirty minutes.
Retry timing survives restarts. Recovery checks are bounded and run one at a time
per camera; a decoded video frame is required before clearing the error.
Updating credentials uses the existing immediate validation flow. Working sibling
streams keep their own health status, and camera URLs are not rewritten.

Stop CamAdmiral without removing its container, credentials, or data:

```console
./stop-camadmiral.sh
```

Run `./start-camadmiral.sh` again to restart the preserved installation.

### Update

Update the repository checkout, then ask the launcher to pull the latest image and recreate
the container:

```console
git pull
./start-camadmiral.sh --update
```

You do not need to stop CamAdmiral first. The launcher pulls the replacement image before
stopping the existing container, then recreates only the container. Credentials,
configuration, discovered and direct RTSP cameras, history, and other state remain in the
`camadmiral-data` volume. If the image pull fails, the existing container is left untouched.

### Build and run from source

To build the current source and start it through the same launcher:

```console
docker build -t camadmiral:local .
CAMADMIRAL_IMAGE=camadmiral:local ./start-camadmiral.sh
```

To replace an existing container with a newly rebuilt local image, add `--update`:

```console
docker build -t camadmiral:local .
CAMADMIRAL_IMAGE=camadmiral:local ./start-camadmiral.sh --update
```

No configuration file is required. On first boot, CamAdmiral generates its master key inside
the data volume. Recreating the container with the same named volume preserves adopted
cameras and credentials. The launcher is a plain shell script containing the complete
`docker volume` and `docker run` commands.

The browser prompts for the printed HTTP Basic credentials. Put CamAdmiral behind an HTTPS
reverse proxy before accessing it across an untrusted network because HTTP Basic credentials
are not encrypted by the application protocol.

The complete persistent state boundary is `/var/lib/camadmiral`. Back up and restore that
volume as a unit. Stop CamAdmiral before making a raw volume copy so the SQLite database and
its generated key are captured consistently.

CamAdmiral checks streams already in use from go2rtc's runtime counters and periodically asks
go2rtc for one small JPEG frame per camera. For an idle camera, that bounded request briefly
opens the source, validates decodable video, refreshes the in-memory table thumbnail, and
disconnects. An active camera reuses its existing upstream connection. Loading the web UI
reads only this cache and never opens a camera stream.

## Telegram notifications

Open **Settings > Notifications** in the web UI to connect a dedicated Telegram bot. Create the bot
with `@BotFather`, paste its token, then use the generated **Open Telegram** link and press
**Start**. CamAdmiral discovers the destination chat from that one-time pairing message, so
you do not need to find or enter a numeric chat ID. Alerts are enabled automatically when
the bot is configured and paired.

<p align="center">
  <img src="docs/images/camadmiral-telegram-alerts.png" alt="CamAdmiral Telegram offline and recovery alerts" width="420">
</p>

Address recovery alerts show the previous and current IP addresses, relay restart, and confirmed
recovery time:

<p align="center">
  <img src="docs/images/camadmiral-address-recovery-alerts.png" alt="CamAdmiral Telegram camera address change and recovery alerts" width="420">
</p>

Use a dedicated bot without an existing webhook. CamAdmiral rejects bots already connected
to another application and never changes their webhook configuration. The bot token and
temporary pairing secret are encrypted with CamAdmiral's master key and are never returned
by the settings API. Alert messages contain the camera name, incident state, and a readable UTC
observation time. Address-change messages also contain the previous and current IP addresses and
the recovery duration. CamAdmiral notifies the configured channel whenever its media relay
restarts, including a restart used to recover changed camera addresses. Messages never contain
camera credentials, media URLs, MAC addresses, or ONVIF identities.

Documentation screenshots use synthetic device identities and TEST-NET addresses.

**Need another notification service?** Please open a PR with the provider.

## Stream settings

Open a camera's **Streams** dialog to enable or disable each stream. In **Roles**, choose
the **Record** and **Detect** streams from the dropdowns. Both roles can use the same stream. For a limited-bandwidth
connection, disable the high-resolution stream and assign both roles to the low-resolution one.

**Save stream settings** stops disabled streams, including health probes, and updates
existing Frigate selections. Saving briefly reconnects all streams through the shared media
relay. Settings survive restarts and camera address recovery; re-enabling a stream restores
its original URL. Disabled streams are omitted from the consumer API.

## Frigate integration

On import and explicit full sync, CamAdmiral checks single-feed imports with a
verified ONVIF identity for a smaller H.264 live feed. It verifies the camera,
probes the video and decodes a frame through the relay before offering the
new feed first in Frigate. Record and Detect keep their original inputs.
Custom stream settings, custom live menus and ambiguous shared cameras are
excluded. A failed check leaves the existing feed in place.

For new automatic role assignments the smallest suitable H.264 profile
(at least 320 × 180 pixels in area) can have a different aspect ratio from
the recording. Check the field of view before configuring zones or masks.

Frigate sync applies camera configuration independently of camera availability. An offline
camera can be synced using its saved stream metadata; video health is shown separately.
Existing cameras or stream aliases that CamAdmiral does not own are reported as conflicts
and are never overwritten automatically, including disabled camera placeholders.

In **Choose cameras**, each selected camera offers **Detection resolution**: original stream
size (default), or custom width and height (initially 640 x 360). Custom dimensions are saved
per camera and Frigate integration and preserved by subsequent syncs. A different aspect ratio
reshapes the detection image; it does not resize recordings or the original live stream.
After changing dimensions for an existing camera, restart Frigate to apply them to its video
processing pipeline. Sync saves the configuration without triggering a restart for this change.

Use **Find Frigate** in Settings > Integrations to find local Frigate APIs on
ports 5000, 8971, and 20000-20999. Choose a result to review its address and
connect it. Already-added endpoints are marked; searching never adds an
integration or syncs cameras automatically. Manual **Add Frigate** remains
available for remote machines, custom ports, and URLs. Local discovery runs
from CamAdmiral's network namespace, so bridge-networked containers may not
see services on the host. Endpoints requiring authentication or HTTPS are
not discovered by this local HTTP search.

Open **Settings > Integrations** and add the HTTP or HTTPS URL for each Frigate API. The URL
may use a loopback address, LAN address, DNS name, IPv6 address, or path-prefixed reverse
proxy. CamAdmiral validates the required configuration and runtime stream capabilities
before saving the integration. It then makes privileged configuration requests to that
endpoint, so connect only to a Frigate API you trust. Redirects are not followed.

Use **Choose cameras** on a Frigate integration to select the adopted cameras that instance
should receive through stable CamAdmiral downstream URLs. The chooser previews the Record and
Detect streams before synchronization. Each Frigate target has one CamAdmiral address mode:

- **LAN IP** is the default and uses the host's current default LAN address. CamAdmiral
  reconciles Frigate when DHCP changes that address.
- **Localhost** renders the hostname `localhost`. It is intended for a Frigate instance
  that shares the host network. CamAdmiral saves the operator's selection without probing
  or overriding it.

The address mode applies to every recording and detection stream synchronized to that Frigate
target. A camera's **Streams** dialog keeps a separate per-camera LAN or Localhost preference
for displaying and copying downstream URLs. Changing that display preference never changes a
Frigate target.

Use **Repair sync** from the Frigate target's actions menu to synchronize the selected cameras
and remove stale Frigate cameras and go2rtc streams in CamAdmiral's reserved `camadmiral_`
namespace. CamAdmiral shows one confirmation with the cleanup counts. Cameras and streams
outside that namespace are never removed or changed by sync repair.

Removal disables recording and the camera, hides it from Frigate's live dashboard,
and removes its managed stream aliases. A disabled configuration entry remains so
Frigate can safely discard pending recording segments after a restart. That entry
can still appear in configuration and administrative views. Full sync preserves
these entries. Selecting the camera again restores its prior recording and dashboard
settings and restarts Frigate to recreate its capture workers.

Frigate integrations are operational settings stored in CamAdmiral's SQLite database.
They are included in the `/var/lib/camadmiral` backup boundary and are managed exclusively
through the web UI, not the YAML process configuration.

**Need another downstream consumer?** Please open a PR with the integration.

## Tests

Run the fast unit and component suite in an environment with the dependencies from
`requirements.txt`:

```console
python -m unittest discover -s tests -v
```

Real synthetic media workflows use the isolated Docker lab under `e2e/`:

```console
python3 e2e/run.py
```

The E2E runner builds the current container and verifies it only through HTTP, RTSP,
process, and persistent-volume boundaries. See [e2e/README.md](e2e/README.md) for its
scenario list and isolation guarantees.

The `CamAdmiral release gate` runs the fast suite for ordinary development commits. A
commit that changes `VERSION` is a release candidate and also runs the complete E2E lab.
Prepare the version metadata before the final validation commit, ideally by squashing it
with the completed feature work. Manual and reusable-workflow runs remain full gates.

The image publisher accepts only the exact versioned commit whose `Run isolated E2E lab`
step succeeded. A later development commit cannot be released by reusing an earlier gate.

CamAdmiral versions follow Reefy's `vYYYY.MM.DD-NN` convention. `VERSION` is the
standalone source version. On Reefy, the platform-injected `REEFY_APP_VERSION` is
authoritative and is displayed in the app footer.

## Optional configuration and external secrets

Mount [camadmiral.example.yaml](camadmiral.example.yaml) at
`/etc/camadmiral/config.yaml` to change the server, storage, or secret paths. An explicitly
configured `secrets.master_key_file` is authoritative and must
exist. This supports Docker Compose secrets and Reefy-managed read-only secret mounts. An
external master key is outside the data-volume backup boundary and must be backed up and
restored separately. The default generated key stays inside the data volume.

### Frigate background recovery

Background synchronization never initiates a whole-Frigate restart. A healthy reader
acknowledges relay/source revisions without disabling the camera only after a complete
recording segment starts after that revision. Camera FPS alone cannot prove recorder
recovery after an RTP reset. Known mismatches in video parameter sets also require
reader recovery instead of acknowledging stale cached codec metadata. Continuous recording gets a 30-second verification window;
quiet motion/event-only cameras wait for a retained segment without an automatic pause. A stalled reader gets
at most two camera reconnect attempts, at least five minutes apart; this budget is
stored with the binding and survives CamAdmiral restarts and source revision changes.
A failed pause or resume stops automatic recovery and asks the operator to inspect
Frigate. Check that the affected camera is enabled in Frigate, and restart Frigate
if needed: Frigate can retain a runtime camera disable across a native restart.
CamAdmiral only retries its own pending resume, at most twice with the same cooldown;
it never re-enables an operator's saved disable.
Only explicit user operations can request a recorder restart: Sync cameras explains the possible interruption, and import/restore retain their existing restart confirmation. Periodic synchronization and Repair sync never restart Frigate.
Reimporting/restoring a binding resets its reconnect budget.
