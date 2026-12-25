# Camera compatibility

These are observations from individual cameras running with CamAdmiral.
Firmware and hardware revisions can change what the camera exposes. The table distinguishes
capabilities reported by the camera from actions verified in testing.

## Tested cameras

| Model | Discovery and adoption | Pan and tilt | Presets | ONVIF zoom |
| --- | --- | --- | --- | --- |
| TP-Link Tapo C210 | Adopted over ONVIF | Controls available | Saved and listed successfully, 8 slots reported | Continuous zoom unavailable |
| TP-Link Tapo C560WS | Adopted after the typed discovery fix, ONVIF service verified | Absolute, relative and continuous movement advertised | Listing verified, 8 slots reported | No zoom movement mode advertised |

Both rows reflect the PTZ preview through `v2026.12.25-00`. Camera firmware
and hardware revisions were not recorded.

## Setup and troubleshooting

### Tapo C210 and C560WS

Create a local **Camera Account** in the Tapo app under **Device Settings >
Advanced Settings**. Use those credentials when adopting the camera.
Run **Scan network** and look for **ONVIF** before adopting if you want PTZ.
The [Tapo setup guide](https://www.tp-link.com/us/support/faq/2680/)
covers ONVIF on port 2020 and RTSP on port 554. The RTSP paths are
`/stream1` and `/stream2`. Adding an RTSP URL alone provides video without
establishing ONVIF control.

### C560WS appears as RTSP only

The tested camera returned a SOAP `InvalidArgVal` fault for generic
WS-Discovery probes. It answered unicast probes specifying either
`dn:NetworkVideoTransmitter` or `tds:Device`. A working ONVIF endpoint can
therefore be missed even when video is reachable.

Starting in preview `v2026.12.25-00`, a full scan retries both types for
verified RTSP responders missing ONVIF. Run a fresh scan after upgrading.
The [multi-subnet regression](../e2e/scenarios.py) checks that a simulated camera
reports both stream profiles and a separate RTSP-only camera stays RTSP-only.

### Pan and tilt work but Zoom is missing

The [C560WS specifications](https://www.tp-link.com/us/home-networking/cloud-camera/tapo-c560ws/)
describe 18× **digital** zoom. The tested camera reported only pan and tilt
spaces in ONVIF `GetNodes`. CamAdmiral hides the zoom buttons when the
camera reports its supported spaces without `ContinuousZoomVelocitySpace`.
Both tested Tapo models showed this behavior.

For a new camera, check for **optical zoom** in the lens specifications,
then verify continuous zoom through ONVIF. A general ONVIF or PTZ label
alone does not establish that the zoom buttons will work.

### C210 video continues but the controls disappear

The tested camera occasionally stopped answering ONVIF while RTSP video
continued. In preview `v2026.12.24-00` and later, Live View remembers
previously detected controls in that browser and retries discovery. During
reconnection, movement and preset actions are disabled. Stop stays available.
The first successful discovery is needed before a new browser knows which
controls to display.

## Add a camera report

Include the exact model, hardware revision, firmware and CamAdmiral version
when known. Record the following separately so another user can reproduce
the result.

1. Describe setup requirements and whether a full scan or explicit address
   found the camera. Identify the adoption method and working stream profiles.
2. Record the movement modes and preset limit reported by `GetNodes`.
3. Say which actions were physically verified, including movement, Stop,
   optical zoom, saving a new preset and recalling it after moving away.
4. Describe failures, recovery steps and anything left untested. Distinguish
   a simulator result from a physical camera test.

Omit credentials, camera names, network addresses, serial numbers, footage,
raw logs and other identifying information.
