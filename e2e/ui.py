from __future__ import annotations

import base64
import contextlib
import json
import os
import re
import select
import socket
import socketserver
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright


ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_DIR = ROOT / "e2e-artifacts"
BASE_URL = os.environ.get("CAMADMIRAL_E2E_WEB_URL", "http://127.0.0.1:18089")
ADMIN_PASSWORD = os.environ.get(
    "CAMADMIRAL_E2E_ADMIN_PASSWORD",
    "synthetic-e2e-admin-password",
)


class UiScenarioFailure(RuntimeError):
    pass


def assert_identity_history_details(page: Page, expected_periods: int) -> None:
    page.goto(BASE_URL, wait_until="domcontentloaded")
    onvif_row = page.locator("#camera-rows tr.camera-row").filter(
        has=page.locator(".protocol-badge", has_text="ONVIF")
    ).first
    expect(onvif_row).to_be_visible(timeout=30_000)
    with page.expect_response(
        lambda response: response.request.method == "GET"
        and response.url.endswith("/identity-history")
    ) as history_response:
        onvif_row.get_by_role("button", name="Details", exact=True).click()
    response = history_response.value
    if not response.ok:
        raise UiScenarioFailure("Camera identity history request failed")
    payload = response.json()
    expected = payload.get("periods") or []
    if len(expected) != expected_periods:
        raise UiScenarioFailure(
            f"Expected {expected_periods} camera identity periods, got {len(expected)}"
        )

    modal = page.locator("#app-modal")
    expect(modal).to_be_visible()
    section = modal.locator(".detail-section").filter(
        has=page.locator(".detail-title", has_text="Identity history")
    )
    expect(section).to_be_visible(timeout=15_000)
    periods = section.locator(".identity-period")
    expect(periods).to_have_count(expected_periods)
    expect(periods.locator(".identity-current")).to_have_count(1)
    for index, period in enumerate(expected):
        item = periods.nth(index)
        values = item.locator(".identity-field-value").all_inner_texts()
        wanted = [
            period.get("ip") or "Unavailable",
            period.get("mac") or "Unavailable",
            period.get("onvif_identity") or "Unavailable",
        ]
        if values != wanted:
            raise UiScenarioFailure(
                f"Camera identity period {index + 1} does not match its API response"
            )
        range_text = item.locator(".identity-period-range").inner_text()
        if "From " not in range_text:
            raise UiScenarioFailure("Camera identity period has no start time")
        if period.get("current"):
            if "Until current" not in range_text:
                raise UiScenarioFailure("Current camera identity has no open-ended range")
            expect(item.locator(".identity-current")).to_have_text("Current")
        elif "Until " not in range_text or "Until current" in range_text:
            raise UiScenarioFailure("Previous camera identity has no end time")

    overflow = section.evaluate(
        """
        section => {
          const body = document.querySelector('#app-modal-body').getBoundingClientRect();
          return Array.from(section.querySelectorAll('.identity-period')).some(period => {
            const bounds = period.getBoundingClientRect();
            return bounds.left < body.left - 0.5 || bounds.right > body.right + 0.5;
          });
        }
        """
    )
    if overflow:
        raise UiScenarioFailure("Camera identity history overflows the mobile details modal")


@contextlib.contextmanager
def live_lab_origin():
    """WebKit omits HTTP Basic credentials on the live WebSocket upgrade.

    Forward to the loopback lab only. Supply the synthetic lab login on
    same-origin upgrades and leave all browser HTTP requests unchanged.
    """
    target = urllib.parse.urlsplit(BASE_URL)
    if target.hostname != "127.0.0.1" or not target.port:
        raise UiScenarioFailure("Expected a loopback lab port")
    login = base64.b64encode(f"admin:{ADMIN_PASSWORD}".encode())

    class LiveConnection(socketserver.BaseRequestHandler):
        def handle(self):
            client = self.request
            client.settimeout(15)
            data = b""
            try:
                while b"\r\n\r\n" not in data:
                    chunk = client.recv(8192)
                    if not chunk or len(data) > 65536:
                        return
                    data += chunk
                headers, rest = data.split(b"\r\n\r\n", 1)
                lines = headers.lower().split(b"\r\n")
                if (b"upgrade: websocket" in lines and b"origin: " + origin.encode() in lines
                        and lines[0].startswith(b"get /internal/cameras/")
                        and not any(line.startswith(b"authorization:") for line in lines)):
                    headers += b"\r\nAuthorization: Basic " + login
                with socket.create_connection((target.hostname, target.port), timeout=15) as app:
                    app.sendall(headers + b"\r\n\r\n" + rest)
                    while True:
                        readable, _, _ = select.select([client, app], [], [], 30)
                        if not readable:
                            return
                        for source in readable:
                            chunk = source.recv(65536)
                            if not chunk:
                                return
                            (app if source is client else client).sendall(chunk)
            except (ConnectionError, TimeoutError):
                return

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), LiveConnection) as server:
        server.daemon_threads = True
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield origin
        finally:
            server.shutdown()


def assert_onvif_ptz(page: Page, origin: str) -> None:
    """Drive the real UI and observe the camera independently of CamAdmiral."""
    fixture = os.environ["CAMADMIRAL_E2E_PTZ"] + "/fixture/"

    def state():
        with urllib.request.urlopen(fixture + "state", timeout=3) as response:
            return json.load(response)

    def online(value):
        with urllib.request.urlopen(fixture + ("online" if value else "offline"), data=b"", timeout=3):
            pass

    def wait_for(label, ready):
        deadline = time.monotonic() + 10
        while True:
            snapshot = state()
            if ready(snapshot):
                return snapshot
            if time.monotonic() >= deadline:
                raise UiScenarioFailure(f"Camera did not report {label}: {snapshot}")
            page.wait_for_timeout(50)

    page.goto(origin, wait_until="domcontentloaded")
    row = page.locator("#camera-rows tr.camera-row").filter(has_text="Synthetic ONVIF camera")
    preview = row.locator(".preview-cell")
    panel = page.locator("#ptz-console")
    select = panel.locator("#ptz-preset-select")
    feedback = panel.locator("#ptz-feedback")

    def button(name):
        return panel.get_by_role("button", name=name, exact=True)

    def hold(name, velocity, renew=False):
        start = state()
        button(name).hover()
        page.mouse.down()
        try:
            wait_for(name, lambda s: s["velocity"] == velocity and
                     s["events"].count("ContinuousMove") >= start["events"].count("ContinuousMove") + (2 if renew else 1))
        finally:
            page.mouse.up()
        end = wait_for("release Stop", lambda s: not any(s["velocity"]) and
                       s["events"].count("Stop") > start["events"].count("Stop"))
        for before, after, speed in zip(start["position"], end["position"], velocity):
            if (speed and (after - before) * speed <= 0) or (not speed and after != before):
                raise UiScenarioFailure(f"Unexpected position after {name}: {end}")
        return end

    frames = []
    streams = page.locator("#live-stream")

    def record_live(socket):
        url = urllib.parse.urlsplit(socket.url)
        if url.path.endswith("/live"):
            selected = urllib.parse.parse_qs(url.query).get("stream_uuid", [""])[0]
            socket.on("framereceived", lambda data: frames.append(selected) if isinstance(data, bytes) else None)

    page.on("websocket", record_live)
    preview.click(timeout=30000)
    expect(panel).to_be_visible(timeout=15000)
    expect(button("Zoom in")).to_be_visible()
    expect(button("Save")).to_be_enabled()
    expect(select).to_be_hidden()
    wait_for("live binary frames", lambda _: len(frames) >= 2)
    def bindings():
        devices = page.request.get(origin + "/internal/discovery").json()["devices"]
        adoption = next(d["adoption"] for d in devices if d.get("display_name") == "Synthetic ONVIF camera")
        return adoption["roles"], {s["profile_token"]: s["stream_uuid"] for s in adoption["streams"]}

    roles, ids = bindings()
    expect(streams).to_be_visible()
    expect(streams).to_have_value("")
    expect(streams.locator("option")).to_have_count(4)
    for token, size in (("main", "1280 × 720"), ("sub", "640 × 360"), ("aux", "800 × 450")):
        expect(streams.locator(f'option[value="{ids[token]}"]')).to_contain_text(size)

    def choose(value):
        before = frames.count(value)
        with page.expect_response(lambda r: r.request.method == "GET"
                                  and urllib.parse.urlsplit(r.url).path.endswith("/ptz/presets")
                                  and urllib.parse.parse_qs(urllib.parse.urlsplit(r.url).query).get(
                                      "stream_uuid", [""])[0] == value) as response:
            streams.select_option(value=value)
        if not response.value.json().get("ptz_available"):
            raise UiScenarioFailure("Selected profile lost PTZ")
        expect(streams).to_have_value(value)
        wait_for("binary frames from selected stream", lambda _: frames.count(value) >= before + 2)
        expect(button("Up")).to_be_enabled()

    choose(ids["main"])
    button("Right").hover()
    page.mouse.down()
    try:
        moving = wait_for("pan on main", lambda s: s["velocity"] == [0.5, 0, 0])
        with page.expect_response(lambda r: r.url.endswith("/ptz/stop?stream_uuid=" + ids["main"])) as stop:
            choose(ids["aux"])
        if not stop.value.ok:
            raise UiScenarioFailure("Stop did not reach the old profile")
        wait_for("Stop on stream switch", lambda s: not any(s["velocity"]) and
                 s["events"].count("Stop") > moving["events"].count("Stop"))
    finally:
        page.mouse.up()
    hold("Left", [-0.5, 0, 0])
    page.locator("#live-close").click()
    page.reload(wait_until="domcontentloaded")
    single = page.locator("#camera-rows tr.camera-row").filter(has_text="Synthetic authenticated camera")
    single.locator(".preview-cell").click()
    expect(streams).to_be_hidden()
    expect(streams).to_have_value("")
    page.locator("#live-close").click()
    preview.click()
    expect(streams).to_have_value(ids["aux"])
    choose(ids["sub"])
    choose("")
    if bindings() != (roles, ids):
        raise UiScenarioFailure("Preview changed stream identities or recording/detection bindings")
    print("Live stream selector E2E passed", json.dumps({"profiles": sorted(ids), "auto": True,
          "switch_stop": True, "remembered": True, "roles_preserved": True}), flush=True)
    hold("Up-right", [0.5, 0.5, 0], renew=True)
    saved = hold("Zoom in", [0, 0, 0.5])
    button("Stop").click()
    wait_for("explicit Stop", lambda s: s["events"].count("Stop") > saved["events"].count("Stop"))
    name = "Gate & path"
    field = panel.get_by_role("textbox", name="New preset name")
    field.fill(name)
    button("Save").click()
    expect(feedback).to_have_text("Position saved.")
    expect(select).to_have_value("slot-1")
    expected = {"slot-1": {"name": name, "position": saved["position"]}}
    if state()["presets"] != expected:
        raise UiScenarioFailure("Camera did not store the displayed position")
    field.fill(name)
    button("Save").click()
    expect(feedback).to_have_text("Choose another name.")
    hold("Left", [-0.5, 0, 0])
    hold("Zoom out", [0, 0, -0.5])
    page.locator("#live-close").click()
    preview.click()
    expect(select.locator("option")).to_have_text([name])
    button("Go").click()
    restored = wait_for("preset recall", lambda s: "GotoPreset" in s["events"] and s["position"] == saved["position"])
    if "Timeout" in restored["events"]:
        raise UiScenarioFailure("Movement timed out before Stop")

    # Lose the ONVIF connection during a hold. RTSP stays up. The camera
    # must stop on its own and the browser must recover without replaying.
    button("Up").hover()
    page.mouse.down()
    try:
        moving = wait_for("tilt", lambda s: s["velocity"] == [0, 0.5, 0])
        frame_count = len(frames)
        online(False)
        expect(feedback).to_contain_text("Reconnecting", timeout=10000)
        expect(panel).to_be_visible()
        for action in ("Up", "Zoom in", "Save", "Go"):
            expect(button(action)).to_be_disabled()
        expect(button("Stop")).to_be_enabled()
        wait_for("camera timeout", lambda s: "Timeout" in s["events"] and not any(s["velocity"]))
        # Observe at least one failed discovery GET during the outage.
        with page.expect_response(lambda r: r.url.endswith("/ptz/presets") and
                                  r.request.method == "GET" and r.status == 503, timeout=15000):
            pass
        if len(frames) <= frame_count:
            raise UiScenarioFailure("Live video stalled during the ONVIF outage")
    finally:
        page.mouse.up()
        online(True)
    expect(button("Up")).to_be_enabled(timeout=20000)
    expect(button("Zoom in")).to_be_enabled()
    expect(button("Save")).to_be_enabled()
    expect(button("Go")).to_be_enabled()
    expect(select).to_have_value("slot-1")
    recovered = state()
    if (recovered["presets"] != expected or recovered["events"].count("SetPreset") != 1
            or recovered["events"].count("GotoPreset") != 1 or any(recovered["velocity"])
            or recovered["events"].count("ContinuousMove") != moving["events"].count("ContinuousMove")
            or recovered["events"].count("GetPresets") <= moving["events"].count("GetPresets")):
        raise UiScenarioFailure(f"Unexpected replay or missing discovery: {recovered}")
    hold("Down", [0, -0.5, 0])

    def assert_toolbar(overlay=False):
        expect(panel).to_be_visible()
        expect(page.locator("#ptz-toggle")).to_have_count(0)
        layout = panel.evaluate("""(controls, overlay) => {
            const frame = document.querySelector('.live-frame');
            const area = frame.getBoundingClientRect();
            const selector = document.querySelector("#live-stream").getBoundingClientRect();
            const box = controls.getBoundingClientRect();
            const body = controls.parentElement;
            const fullscreen = document.querySelector('#live-fullscreen').getBoundingClientRect();
            return {
                selector: selector.width > 0 && selector.top >= area.bottom &&
                    selector.left >= area.left - 1 && selector.right <= area.right + 1 &&
                    (overlay || selector.bottom <= box.top),
                placement: overlay
                    ? box.left >= area.left && box.left - area.left < 24 &&
                      box.top >= area.top && box.right < area.right &&
                      box.bottom <= area.bottom && area.bottom - box.bottom < 24
                    : box.top >= area.bottom,
                clear: !frame.contains(controls) && (box.top >= fullscreen.bottom || box.right <= fullscreen.left),
                fits: body.scrollWidth <= body.clientWidth && controls.scrollWidth <= controls.clientWidth,
                inside: [...controls.querySelectorAll('button, select, input')].every(input => {
                    const rect = input.getBoundingClientRect();
                    return !rect.width || (rect.top >= box.top - 1 && rect.bottom <= box.bottom + 1 &&
                        rect.left >= box.left - 1 && rect.right <= box.right + 1);
                }),
            };
        }""", overlay)
        if not all(layout.values()):
            raise UiScenarioFailure(f"PTZ layout failed at {page.viewport_size}: {layout}")

    assert_toolbar()
    fullscreen = page.locator("#live-fullscreen")
    expect(fullscreen).to_have_accessible_name("Open fullscreen")
    # Enter fullscreen while still holding the pointer. Stop must arrive
    # before pointer release, without relying on the camera timeout.
    button("Right").hover()
    page.mouse.down()
    try:
        moving = wait_for("pan before fullscreen", lambda s: s["velocity"] == [0.5, 0, 0])
        fullscreen.press("Enter")
        expect(panel).to_be_hidden()
        expect(page.locator("#live-title")).to_be_hidden()
        expect(streams).to_be_hidden()
        expect(fullscreen).to_have_accessible_name("Exit fullscreen")
        expect(page.locator("#live-modal button:visible")).to_have_count(1)
        expect(page.locator(".live-frame #ptz-console")).to_have_count(0)
        stopped = wait_for("Stop while hidden", lambda s: not any(s["velocity"]) and
                           s["events"].count("Stop") > moving["events"].count("Stop"))
        if stopped["events"].count("Timeout") != moving["events"].count("Timeout"):
            raise UiScenarioFailure("Camera timed out instead of receiving Stop")
        frame_count = len(frames)
        wait_for("video while controls hidden", lambda _: len(frames) > frame_count)
        page.wait_for_timeout(1400)  # Cross the movement renewal interval.
        if state()["events"].count("ContinuousMove") != stopped["events"].count("ContinuousMove"):
            raise UiScenarioFailure("Hidden controls renewed camera movement")
    finally:
        page.mouse.up()
    fullscreen.click()
    expect(fullscreen).to_have_accessible_name("Open fullscreen")
    assert_toolbar()
    expect(select).to_have_value("slot-1")
    page.locator("#live-close").click()

    def presets_response(response):
        return response.request.method == "GET" and response.url.endswith("/ptz/presets")

    page.reload(wait_until="domcontentloaded")
    fixed = page.locator("#camera-rows tr.camera-row").filter(has_text="Synthetic open camera")
    with page.expect_response(presets_response) as fixed_response:
        fixed.locator(".preview-cell").click()
    expect(streams).to_be_visible()
    expect(streams.locator("option")).to_have_count(3)
    expect(streams).to_have_value("")
    if fixed_response.value.json().get("ptz_available") is not False:
        raise UiScenarioFailure("Expected a fixed RTSP camera without PTZ")
    expect(page.locator("#ptz-toggle")).to_have_count(0)
    expect(panel).to_be_hidden()
    page.locator("#live-close").click()
    with page.expect_response(presets_response):
        preview.click()
    expect(select).to_have_value("slot-1")
    assert_toolbar()
    original_viewport = page.viewport_size
    page.set_viewport_size({"width": 844, "height": 390})
    assert_toolbar()
    page.set_viewport_size({"width": 1280, "height": 850})
    assert_toolbar(overlay=True)
    choose(ids["main"])
    assert_toolbar(overlay=True)
    expect(select).to_have_value("slot-1")
    hold("Right", [0.5, 0, 0])
    fullscreen.click()
    expect(panel).to_be_hidden()
    expect(streams).to_be_hidden()
    expect(fullscreen).to_have_accessible_name("Exit fullscreen")
    fullscreen.click()
    expect(fullscreen).to_have_accessible_name("Open fullscreen")
    assert_toolbar(overlay=True)
    expect(streams).to_have_value(ids["main"])
    choose("")
    page.set_viewport_size(original_viewport)
    assert_toolbar()
    expect(select.locator("option")).to_have_text([name])
    hold("Left", [-0.5, 0, 0])
    if state()["presets"] != expected:
        raise UiScenarioFailure("Entering fullscreen changed saved presets")
    page.locator("#live-close").click()
    preview.click()
    expect(panel).to_be_visible()
    expect(button("Zoom in")).to_be_enabled()
    page.locator("#live-close").click()
    print("PTZ toolbar E2E passed", json.dumps({"mobile_below": True, "desktop_overlay": True, "fullscreen_stop": True, "fixed_hidden": True}), flush=True)
    page.remove_listener("websocket", record_live)
    print("ONVIF PTZ browser E2E passed", len(frames), "frames", json.dumps(state(), sort_keys=True), flush=True)


def assert_mobile_camera_actions(page: Page) -> None:
    page.goto(BASE_URL, wait_until="domcontentloaded")
    page.locator("#camera-rows tr.camera-row").nth(2).wait_for(
        state="attached", timeout=30_000
    )

    action_layout = page.locator(".dashboard-actions").evaluate(
        """
        controls => {
          const scan = controls.querySelector("#scan").getBoundingClientRect();
          const add = controls.querySelector("#show-add-rtsp").getBoundingClientRect();
          return {
            sameRow: Math.abs(scan.top - add.top) < 1,
            primaryLast: add.left < scan.left,
            touchTargets: scan.height >= 44 && add.height >= 44,
            equalSize: Math.abs(scan.width - add.width) < 1 && Math.abs(scan.height - add.height) < 1,
            insideViewport: scan.left >= 0 && add.right <= window.innerWidth + 0.5,
          };
        }
        """
    )
    failed_rules = [name for name, passed in action_layout.items() if not passed]
    if failed_rules:
        raise UiScenarioFailure(
            f"Mobile dashboard action bar failed: {', '.join(failed_rules)}"
        )
    if page.get_by_role("heading", name="Cameras").count():
        raise UiScenarioFailure("Dashboard repeats the Cameras heading")
    page.get_by_role("button", name="Scan network").click()
    expect(page.get_by_role("heading", name="Scan network")).to_be_visible()
    expect(page.locator("#scan-card")).to_be_visible()
    expect(page.locator("#app-modal")).to_be_hidden()
    expect(page.locator("#scan-start")).to_be_visible()
    expect(page.locator("#scan-run-status")).to_be_hidden()
    expect(page.locator("#scan-results")).to_be_hidden()
    if page.get_by_text("Excluded", exact=True).count():
        raise UiScenarioFailure("Removed subnet is shown as Excluded")
    network_count = page.locator("#scan-network-list .scan-network-row").count()
    expect(page.locator("#scan-network-add")).to_be_hidden()
    detected_cidr = page.evaluate(
        """async () => {
            const response = await fetch('/internal/discovery/networks', {cache: 'no-store'});
            const payload = await response.json();
            return payload.networks?.find(network => network.source === 'detected' && network.selected)?.cidr || null;
        }"""
    )
    if detected_cidr:
        detected_network = page.locator("#scan-network-list .scan-network-row").filter(
            has_text=detected_cidr
        ).first
        expect(detected_network.locator(".scan-network-description")).to_contain_text(
            "Auto-discovered on"
        )
        if detected_network.get_by_role("button", name="Remove").count():
            raise UiScenarioFailure("Detected subnet has a delete action")
        detected_checkbox = detected_network.get_by_role(
            "checkbox", name=f"Include {detected_cidr} in scans"
        )
        detected_checkbox.uncheck()
        expect(page.locator("#scan-network-list .scan-network-row")).to_have_count(
            network_count
        )
        detected_network = page.locator("#scan-network-list .scan-network-row").filter(
            has_text=detected_cidr
        ).first
        detected_checkbox = detected_network.get_by_role(
            "checkbox", name=f"Include {detected_cidr} in scans"
        )
        expect(detected_checkbox).not_to_be_checked()
        expect(detected_checkbox).to_be_enabled()
        page.get_by_role("button", name="Collapse scan network").click()
        page.get_by_role("button", name="Scan network").click()
        detected_network = page.locator("#scan-network-list .scan-network-row").filter(
            has_text=detected_cidr
        ).first
        detected_checkbox = detected_network.get_by_role(
            "checkbox", name=f"Include {detected_cidr} in scans"
        )
        expect(detected_checkbox).not_to_be_checked()
        detected_checkbox.check()
        detected_network = page.locator("#scan-network-list .scan-network-row").filter(
            has_text=detected_cidr
        ).first
        expect(
            detected_network.get_by_role(
                "checkbox", name=f"Include {detected_cidr} in scans"
            )
        ).to_be_checked()
        expect(page.locator("#scan-network-list .scan-network-row")).to_have_count(
            network_count
        )
        expect(page.locator("#scan-network-input")).to_be_enabled()
    custom_networks = page.locator("#scan-network-list .scan-network-row").filter(
        has_text="Custom added"
    )
    if custom_networks.count():
        expect(custom_networks.first.locator(".scan-network-description")).to_have_text(
            "Custom added"
        )
    page.locator("#scan-network-add-toggle").click()
    expect(page.locator("#scan-network-add")).to_be_visible()
    add_button_below_last_subnet = page.locator("#scan-network-add-toggle").evaluate(
        "button => button.getBoundingClientRect().top >= "
        "document.querySelector('#scan-network-list').getBoundingClientRect().bottom"
    )
    if not add_button_below_last_subnet:
        raise UiScenarioFailure("Add subnet action is not below the subnet list")
    page.locator("#scan-network-input").fill("10.0.0.0/8")
    page.locator("#scan-network-add button[type=submit]").click()
    expect(page.locator("#scan-network-settings-status")).to_contain_text(
        "limited to 1,024"
    )
    expect(page.locator("#scan-network-list .scan-network-row")).to_have_count(
        network_count
    )
    expect(page.locator("#scan-log-details")).not_to_have_attribute("open", "")
    expect(page.locator("#scan-log")).to_be_hidden()
    page.locator("#scan-log-details summary").click()
    expect(page.locator("#scan-log")).to_be_visible()
    page.get_by_role("button", name="Collapse scan network").click()

    page.get_by_role("button", name="Add RTSP camera").click()
    expect(page.get_by_role("heading", name="Add RTSP camera")).to_be_visible()
    expect(page.locator("#manual-card")).to_be_visible()
    expect(page.locator("#app-modal")).to_be_hidden()
    page.get_by_role("button", name="Collapse RTSP camera form").click()

    list_surface = page.locator(".camera-list-surface")
    attached_controls = list_surface.evaluate(
        "surface => surface.contains(document.querySelector('#toolbar')) && "
        "surface.contains(document.querySelector('#camera-table'))"
    )
    if not attached_controls:
        raise UiScenarioFailure("Camera filters and table do not share one surface")

    protocol_badges = set(
        page.locator("#camera-rows .connectivity-protocols .protocol-badge").all_inner_texts()
    )
    missing_protocols = {"ONVIF", "RTSP"} - protocol_badges
    if missing_protocols:
        missing = ", ".join(sorted(missing_protocols))
        raise UiScenarioFailure(f"Connectivity is missing protocol badges: {missing}")

    if page.get_by_role("button", name="Live", exact=True).count():
        raise UiScenarioFailure("Camera actions repeat the thumbnail live-view control")
    page.locator("#camera-rows .preview-cell").first.click()
    expect(page.locator("#live-modal")).to_be_visible()
    expect(page.locator("#live-title")).to_contain_text("Live view")
    page.locator("#live-close").click()

    # Reopen a known camera during a discovery outage. Recovery must be
    # automatic and must never issue a movement or a preset write.
    ptz_calls = []
    def ptz_fixture(route):
        request = route.request
        operation = request.url.rsplit("/", 1)[-1]
        if request.method != "GET":
            if operation != "stop":
                ptz_calls.append("write")
            route.fulfill(json={"status": "stopped"})
            return
        ptz_calls.append("list")
        if len(ptz_calls) == 2:
            route.fulfill(status=409, json={"status": "offline", "ptz_available": False})
            return
        route.fulfill(json={
            "status": "ok", "ptz_available": True, "continuous_zoom": False, "max_presets": 8,
            "presets": [{"name": "Entry", "token": "1"}],
        })

    pattern = "**/internal/cameras/*/ptz/**"
    page.route(pattern, ptz_fixture)
    try:
        preview = page.locator("#camera-rows .preview-cell").first
        panel = page.locator("#ptz-console")
        up = panel.get_by_role("button", name="Up", exact=True)
        preview.click()
        expect(up).to_be_enabled()
        expect(panel.locator("#ptz-preset-select")).to_have_value("1")
        page.locator("#live-close").click()
        preview.click()
        expect(panel).to_be_visible()
        expect(panel.locator("#ptz-feedback")).to_contain_text("Reconnecting")
        expect(up).to_be_disabled()
        expect(panel.locator(".ptz-zoom")).to_be_hidden()
        expect(up).to_be_enabled(timeout=10000)
        expect(panel.locator("#ptz-preset-select")).to_have_value("1")
        expect(panel.locator(".ptz-zoom")).to_be_hidden()
        expect(page.locator("#ptz-toggle")).to_have_count(0)
        expect(page.locator(".live-frame #ptz-console")).to_have_count(0)
        if "write" in ptz_calls or ptz_calls.count("list") < 3:
            raise UiScenarioFailure("Unexpected PTZ requests during offline recovery")
        page.locator("#live-close").click()
    finally:
        page.unroute(pattern, ptz_fixture)

    failures: list[str] = page.locator("#camera-rows tr.camera-row").evaluate_all(
        """
        cards => {
          const failures = [];
          cards.forEach((card, cardIndex) => {
            card.scrollIntoView({block: "center"});
            const actionCell = card.querySelectorAll("td")[4];
            if (!actionCell) {
              failures.push(`camera card ${cardIndex + 1} has no action cell`);
              return;
            }
            const cardBounds = card.getBoundingClientRect();
            const cellBounds = actionCell.getBoundingClientRect();
            const buttons = actionCell.querySelectorAll("button.row-action");
            if (!buttons.length) {
              failures.push(`camera card ${cardIndex + 1} has no action buttons`);
              return;
            }
            buttons.forEach((button, buttonIndex) => {
              const label = button.innerText.trim() || `button ${buttonIndex + 1}`;
              const bounds = button.getBoundingClientRect();
              if (bounds.bottom > cellBounds.bottom + 0.5) {
                failures.push(
                  `${label} extends below its action row on camera card ${cardIndex + 1}`
                );
              }
              if (bounds.bottom > cardBounds.bottom + 0.5) {
                failures.push(`${label} extends below camera card ${cardIndex + 1}`);
              }
            });
          });
          return failures;
        }
        """
    )
    if failures:
        raise UiScenarioFailure("; ".join(failures))

    streams = page.get_by_role("button", name="Streams").first
    expect(streams).to_be_visible()
    streams.click()
    expect(page.locator("#app-modal-title")).to_contain_text("streams")
    modal = page.locator("#app-modal")
    expect(modal).to_be_visible()
    if modal.get_by_text("Frigate destinations", exact=True).count():
        raise UiScenarioFailure("Streams still duplicates Frigate destination controls")
    page.locator("#app-modal-close").click()


def assert_downstream_password_masking(page: Page) -> None:
    page.add_init_script(
        """
        Object.defineProperty(navigator, "clipboard", {
          configurable: true,
          value: {
            writeText: async value => { window.__camadmiralCopiedText = value; }
          }
        });
        """
    )
    page.reload(wait_until="domcontentloaded")
    page.locator("#camera-rows tr.camera-row").nth(2).wait_for(
        state="attached", timeout=30_000
    )
    streams = page.get_by_role("button", name="Streams").first
    streams.click()
    page.locator("#app-modal-body .downstream-url").filter(
        has_text="rtsp://"
    ).first.wait_for(state="visible", timeout=30_000)
    access = page.evaluate(
        """
        async () => {
          const response = await fetch("/internal/media/access", {
            method: "POST",
            headers: {"X-CamAdmiral-Action": "reveal-media-access"}
          });
          return response.json();
        }
        """
    )
    displayed_urls = page.locator("#app-modal-body .downstream-url")
    displayed = displayed_urls.first.inner_text()
    if ":********@" not in displayed:
        raise UiScenarioFailure("Downstream URL does not show a fixed password mask")
    if access["password"] in page.locator("#app-modal-body").inner_text():
        raise UiScenarioFailure("Streams modal exposes the downstream password")
    attributes = displayed_urls.evaluate_all(
        "elements => elements.flatMap(element => [element.title, element.getAttribute('aria-label')])"
    )
    if any(access["password"] in str(value or "") for value in attributes):
        raise UiScenarioFailure("Downstream password is exposed in a URL attribute")

    localhost = page.get_by_role("radio", name="Localhost")
    with page.expect_response(
        lambda response: response.request.method == "POST"
        and "/stream-address" in response.url
    ) as localhost_save:
        localhost.check()
    if not localhost_save.value.ok:
        raise UiScenarioFailure("Localhost stream address choice was not saved")
    expect(localhost).to_be_checked()
    expect(displayed_urls.first).to_contain_text("@localhost:")

    page.locator("#app-modal-close").click()
    page.reload(wait_until="domcontentloaded")
    page.locator("#camera-rows tr.camera-row").nth(2).wait_for(
        state="attached", timeout=30_000
    )
    page.get_by_role("button", name="Streams").first.click()
    localhost = page.get_by_role("radio", name="Localhost")
    expect(localhost).to_be_checked()
    displayed_urls = page.locator("#app-modal-body .downstream-url")
    expect(displayed_urls.first).to_contain_text("@localhost:")

    lan = page.get_by_role("radio", name="LAN", exact=True)
    with page.expect_response(
        lambda response: response.request.method == "POST"
        and "/stream-address" in response.url
    ) as lan_save:
        lan.check()
    if not lan_save.value.ok:
        raise UiScenarioFailure("LAN stream address choice was not saved")
    expect(lan).to_be_checked()
    expect(displayed_urls.first).not_to_contain_text("@localhost:")

    copy_button = page.locator("#app-modal-body .copy-button").first
    copy_button.click()
    expect(copy_button).to_have_text("✓", timeout=5_000)
    copied = page.evaluate("window.__camadmiralCopiedText")
    parsed = urllib.parse.urlsplit(copied)
    if urllib.parse.unquote(parsed.password or "") != access["password"]:
        raise UiScenarioFailure("Copied downstream URL does not contain its real password")
    if "********" in copied:
        raise UiScenarioFailure("Copied downstream URL contains the display mask")


def assert_direct_rtsp_camera_flow(page: Page) -> None:
    page.goto(BASE_URL, wait_until="domcontentloaded")

    def add_camera(name: str, path: str) -> None:
        page.get_by_role("button", name="Add RTSP camera").click()
        expect(page.get_by_role("heading", name="Add RTSP camera")).to_be_visible()
        password_alignment = page.locator("#direct-rtsp-password-toggle").evaluate(
            """
            button => {
              const input = document.querySelector('#direct-rtsp-password');
              const buttonBounds = button.getBoundingClientRect();
              const inputBounds = input.getBoundingClientRect();
              return {
                centered: Math.abs(
                  (buttonBounds.top + buttonBounds.height / 2) -
                  (inputBounds.top + inputBounds.height / 2)
                ) <= 1,
                contained:
                  buttonBounds.top >= inputBounds.top &&
                  buttonBounds.bottom <= inputBounds.bottom,
              };
            }
            """
        )
        if not all(password_alignment.values()):
            raise UiScenarioFailure(
                "Direct RTSP password visibility control is not centered in its input"
            )
        page.locator("#direct-camera-name").fill(name)
        page.locator("#direct-rtsp-url-1").fill(f"rtsp://rtsp-bridge:8554/{path}")
        page.locator("#direct-rtsp-username").fill("operator")
        page.locator("#direct-rtsp-password").fill("synthetic-bridge-secret")
        with page.expect_response(
            lambda response: response.request.method == "POST"
            and response.url.endswith("/internal/cameras/rtsp")
        ) as adoption_response:
            page.get_by_role("button", name="Validate and adopt").click()
        if adoption_response.value.status != 201:
            raise UiScenarioFailure(
                f"Direct RTSP camera creation returned HTTP {adoption_response.value.status}"
            )
        expect(page.locator("#manual-card")).to_be_hidden(timeout=30_000)
        row = page.locator("#camera-rows tr.camera-row").filter(has_text=name)
        expect(row).to_be_visible(timeout=30_000)
        expect(row).to_contain_text("Direct RTSP")
        expect(row).to_contain_text("rtsp-bridge")

    add_camera("Synthetic bridge entrance", "entrance")
    add_camera("Synthetic bridge loading", "loading")

    rows = page.locator("#camera-rows tr.camera-row").filter(has_text="Synthetic bridge")
    expect(rows).to_have_count(2)
    first = rows.filter(has_text="Synthetic bridge entrance")
    first.get_by_role("button", name="Details", exact=True).click()
    expect(page.locator("#app-modal")).to_be_visible()
    if page.locator("#app-modal").get_by_text("Identity history", exact=True).count():
        raise UiScenarioFailure("Direct RTSP camera exposes discovery identity history")
    page.locator("#app-modal-close").click()

    page.get_by_role("button", name="Add RTSP camera").click()
    page.locator("#direct-camera-name").fill("Synthetic duplicate")
    page.locator("#direct-rtsp-url-1").fill("rtsp://RTSP-BRIDGE.:8554/entrance")
    page.locator("#direct-rtsp-username").fill("operator")
    page.locator("#direct-rtsp-password").fill("synthetic-bridge-secret")
    with page.expect_response(
        lambda response: response.request.method == "POST"
        and response.url.endswith("/internal/cameras/rtsp")
    ) as duplicate_response:
        page.get_by_role("button", name="Validate and adopt").click()
    if duplicate_response.value.status != 409:
        raise UiScenarioFailure(
            f"Duplicate direct RTSP URL returned HTTP {duplicate_response.value.status}"
        )
    expect(page.locator("#direct-rtsp-status")).to_contain_text("already assigned")
    expect(page.locator("#manual-card")).to_be_visible()
    expect(page.locator("#camera-rows tr.camera-row").filter(has_text="Synthetic duplicate")).to_have_count(0)
    page.get_by_role("button", name="Collapse RTSP camera form").click()


def assert_camera_unadopt_block_and_restore(page: Page) -> None:
    page.goto(BASE_URL, wait_until="domcontentloaded")
    onvif_row = page.locator("#camera-rows tr.camera-row").filter(
        has=page.locator(".protocol-badge", has_text="ONVIF")
    ).first
    expect(onvif_row).to_be_visible(timeout=30_000)
    onvif_row.get_by_role("button", name=re.compile(r"^More actions for")).click()
    action_menu = page.locator("#camera-action-menu")
    expect(action_menu).to_be_visible()
    expect(page.locator("#app-modal")).to_be_hidden()
    action_menu.get_by_role("menuitem", name="Unadopt", exact=True).click()
    expect(page.locator("#confirm-modal")).to_be_visible()
    with page.expect_response(
        lambda response: response.request.method == "DELETE"
        and "/internal/cameras/" in response.url
    ) as unadopt_response:
        page.locator("#confirm-action").click()
    if not unadopt_response.value.ok:
        raise UiScenarioFailure("Camera could not be unadopted through the UI")

    onvif_row = page.locator("#camera-rows tr.camera-row").filter(
        has=page.locator(".protocol-badge", has_text="ONVIF")
    ).first
    expect(onvif_row.get_by_role("button", name="Adopt", exact=True)).to_be_visible(
        timeout=30_000
    )
    expect(onvif_row.locator(".device-status")).to_contain_text("online")
    onvif_row.get_by_role("button", name=re.compile(r"^More actions for")).click()
    action_menu.get_by_role("menuitem", name="Block device").click()
    expect(page.locator("#confirm-modal")).to_be_visible()
    with page.expect_response(
        lambda response: response.request.method == "POST"
        and response.url.endswith("/block")
    ) as block_response:
        page.locator("#confirm-action").click()
    if not block_response.value.ok:
        raise UiScenarioFailure("Device could not be blocked through the UI")

    page.reload(wait_until="domcontentloaded")
    expect(page.locator("#blocked-count")).to_have_text("1", timeout=30_000)
    page.locator('[data-camera-filter="blocked"]').click()
    blocked_row = page.locator("#camera-rows tr.camera-row").first
    expect(blocked_row).to_be_visible()
    expect(blocked_row).to_contain_text("blocked")
    blocked_row.get_by_role("button", name="Unblock").click()
    with page.expect_response(
        lambda response: response.request.method == "DELETE"
        and "/internal/discovery/blocked/" in response.url
    ) as unblock_response:
        page.locator("#confirm-action").click()
    if not unblock_response.value.ok:
        raise UiScenarioFailure("Device could not be unblocked through the UI")

    expect(page.locator("#blocked-count")).to_have_text("0", timeout=30_000)
    page.locator('[data-camera-filter="all"]').click()
    onvif_row = page.locator("#camera-rows tr.camera-row").filter(
        has=page.locator(".protocol-badge", has_text="ONVIF")
    ).first
    onvif_row.get_by_role("button", name="Adopt", exact=True).click()
    adopt_modal = page.locator("#app-modal")
    expect(adopt_modal.get_by_role("button", name="Adopt camera")).to_be_visible(
        timeout=30_000
    )
    adopt_modal.get_by_role("button", name="Adopt camera").click()
    expect(onvif_row.get_by_role("button", name="Streams")).to_be_visible(timeout=60_000)


def assert_desktop_stream_layout(page: Page) -> None:
    page.goto(BASE_URL, wait_until="domcontentloaded")
    page.locator("#camera-rows tr.camera-row").nth(2).wait_for(
        state="attached", timeout=30_000
    )
    page.get_by_role("button", name="Streams").first.click()
    if page.get_by_text("Frigate destinations", exact=True).count():
        raise UiScenarioFailure("Streams still duplicates Frigate destination controls")
    page.locator("#app-modal-body .profile-name").first.evaluate(
        "node => { node.textContent = 'MediaProfile_Channel1_MainStream_With_A_Long_Technical_Name'; }"
    )
    collisions = page.locator("#app-modal-body .profile").evaluate_all(
        """
        profiles => profiles.filter(profile => {
          const identity = profile.querySelector('.stream-identity').getBoundingClientRect();
          const metadata = profile.querySelector('.profile-metadata').getBoundingClientRect();
          const access = profile.querySelector('.stream-access').getBoundingClientRect();
          return identity.right > access.left + 0.5 || metadata.right > access.left + 0.5;
        }).length
        """
    )
    if collisions:
        raise UiScenarioFailure("Stream profile details overlap the downstream URL column")


def assert_mobile_settings(page: Page) -> None:
    page.goto(f"{BASE_URL}/settings/notifications", wait_until="domcontentloaded")
    expect(page.locator("#settings-view")).to_be_visible(timeout=15_000)
    expect(page.locator("#dashboard-view")).to_be_hidden()
    expect(page.locator("#incidents-view")).to_be_hidden()
    expect(page.get_by_role("heading", name="Telegram notifications")).to_be_visible()
    expect(page.get_by_role("link", name="Settings")).to_have_attribute("aria-current", "page")
    expect(page.get_by_role("link", name="Notifications")).to_have_attribute("aria-current", "page")

    sync_state: dict[str, object] = {
        "selected": set(),
        "pending_until": {},
        "address_mode": "lan",
        "synced_modes": [],
        "hold_initial_sync": True,
    }

    def synthetic_frigate_targets(route) -> None:
        selected = sync_state["selected"]
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(
                {
                    "targets": [
                        {
                            "target_id": "synthetic-target",
                            "name": "Synthetic Frigate",
                            "api_url": "http://192.0.2.20:5000",
                            "connection_status": "connected",
                            "selected_cameras": len(selected),
                            "last_checked_at": "2026-01-01T00:00:00Z",
                            "last_error_code": None,
                            "restart_recommended": False,
                            "address_mode": sync_state["address_mode"],
                        }
                    ]
                }
            ),
        )

    def synthetic_discovery(route) -> None:
        response = route.fetch()
        payload = response.json()
        selected = sync_state["selected"]
        pending_until = sync_state["pending_until"]
        for device in payload.get("devices", []):
            adoption = device.get("adoption")
            if not adoption or not adoption.get("camera_uuid"):
                continue
            camera_uuid = adoption["camera_uuid"]
            status = "not_synced"
            if camera_uuid in selected:
                status = (
                    "pending"
                    if (sync_state["hold_initial_sync"]
                        or time.monotonic() < pending_until.get(camera_uuid, 0))
                    else "applied"
                )
            adoption["frigate"] = [
                {
                    "target_id": "synthetic-target",
                    "target": "Synthetic Frigate",
                    "selected": camera_uuid in selected,
                    "address_mode": sync_state["address_mode"],
                    "status": status,
                }
            ]
            adoption["thumbnail_captured_at"] = "2026-01-01T00:00:00Z"
        route.fulfill(
            status=response.status,
            content_type="application/json",
            body=json.dumps(payload),
        )

    def synthetic_camera_sync(route) -> None:
        camera_uuid = urllib.parse.unquote(route.request.url.rsplit("/", 1)[-1])
        selected = sync_state["selected"]
        pending_until = sync_state["pending_until"]
        if route.request.method == "POST":
            body = route.request.post_data_json
            sync_state["synced_modes"].append(body.get("address_mode"))
            selected.add(camera_uuid)
            pending_until[camera_uuid] = time.monotonic() + 2.0
            route.fulfill(
                status=202,
                content_type="application/json",
                body='{"status":"syncing","selected":true,"queued":true}',
            )
        else:
            selected.discard(camera_uuid)
            pending_until.pop(camera_uuid, None)
            route.fulfill(
                status=200,
                content_type="application/json",
                body='{"status":"removed","selected":false}',
            )

    def synthetic_target_address(route) -> None:
        body = route.request.post_data_json
        sync_state["address_mode"] = body["address_mode"]
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(
                {
                    "status": "updated",
                    "address_mode": body["address_mode"],
                    "target": {"address_mode": body["address_mode"]},
                }
            ),
        )
    page.route("**/internal/frigate-targets", synthetic_frigate_targets)
    page.route("**/internal/discovery", synthetic_discovery)
    page.route(
        "**/internal/frigate-targets/synthetic-target/address",
        synthetic_target_address,
    )
    page.route(
        "**/internal/frigate-targets/synthetic-target/cameras/**",
        synthetic_camera_sync,
    )
    page.get_by_role("link", name="Integrations").click()
    expect(page).to_have_url(re.compile(r"/settings/integrations$"))
    expect(page.get_by_role("heading", name="Frigate integrations")).to_be_visible()
    expect(page.get_by_role("heading", name="Telegram notifications")).to_be_hidden()
    expect(page.get_by_role("link", name="Integrations")).to_have_attribute("aria-current", "page")
    expect(page.locator("a.app-brand")).to_have_attribute("href", "/")
    target = page.locator(".frigate-target").filter(has_text="Synthetic Frigate")
    expect(target).to_contain_text("0 synced cameras")
    choose = target.get_by_role("button", name="Choose cameras")
    expect(choose).to_be_visible()
    choose.click()
    modal = page.locator("#app-modal")
    expect(page.get_by_role("heading", name="Choose cameras for Synthetic Frigate")).to_be_visible()
    choices = modal.locator(".frigate-camera-choice")
    expect(choices.first).to_be_visible()
    if choices.count() < 1:
        raise UiScenarioFailure("Frigate camera chooser has no adopted cameras")
    if not modal.locator(".frigate-camera-thumbnail img").count():
        raise UiScenarioFailure("Frigate camera chooser has no cached thumbnails")
    first_checkbox = choices.first.get_by_role("checkbox")
    expect(first_checkbox).not_to_be_checked()
    first_checkbox.check()
    expect(modal.get_by_text("Record", exact=True).first).to_be_visible()
    expect(modal.get_by_text("Detect", exact=True).first).to_be_visible()
    expect(modal.get_by_role("radio", name="LAN")).to_be_checked()
    lan_url = modal.locator(".frigate-camera-stream-url").first.inner_text()
    access = page.evaluate(
        """
        async () => {
          const response = await fetch("/internal/media/access", {
            method: "POST",
            headers: {"X-CamAdmiral-Action": "reveal-media-access"}
          });
          return response.json();
        }
        """
    )
    expected_lan_host = access.get("lan_host")
    if (
        not expected_lan_host
        or f"@{expected_lan_host}:" not in lan_url
        or "@localhost:" in lan_url
        or not lan_url.startswith("rtsp://")
    ):
        raise UiScenarioFailure(f"LAN stream preview is invalid: {lan_url}")
    modal.get_by_role("radio", name="Localhost").check()
    expect(modal.locator(".frigate-camera-stream-url").first).to_contain_text("@localhost:")
    with page.expect_response(
        lambda response: response.request.method == "POST"
        and "/internal/frigate-targets/synthetic-target/cameras/" in response.url
    ):
        modal.get_by_role("button", name="Sync cameras").click()
    syncing = modal.get_by_role("button", name="Syncing...")
    expect(syncing).to_be_visible()
    # Progress updates replace the chooser inside the persistent modal.
    # Resolve and measure the current spinner in the same browser turn.
    spinner_metrics = modal.evaluate(
        """
        dialog => {
          const matches = dialog.querySelectorAll(".frigate-camera-chooser-actions button.syncing-action .inline-spinner");
          if (matches.length !== 1) throw new Error("Expected exactly one sync spinner");
          const spinner = matches[0];
          const bounds = spinner.getBoundingClientRect();
          const style = getComputedStyle(spinner);
          return {width: bounds.width, height: bounds.height, flex: style.flex};
        }
        """
    )
    if (
        abs(float(spinner_metrics["width"]) - 14) > 0.5
        or abs(float(spinner_metrics["height"]) - 14) > 0.5
        or not str(spinner_metrics["flex"]).startswith("0 0")
    ):
        raise UiScenarioFailure(f"Sync spinner geometry is distorted: {spinner_metrics}")
    # Keep the mocked operation pending until its progress UI is measured.
    # A fixed two-second delay can remove the spinner between visibility and
    # geometry reads on a loaded runner. Assertions and geometry stay exact.
    sync_state["hold_initial_sync"] = False
    expect(modal.locator(".frigate-camera-state.applied")).to_have_text(
        "Synced", timeout=10_000
    )
    expect(modal).to_be_visible()
    expect(modal.get_by_role("button", name="Sync cameras")).to_be_enabled()
    if sync_state["address_mode"] != "localhost" or sync_state["synced_modes"] != ["localhost"]:
        raise UiScenarioFailure(f"Frigate target address mode was not persisted: {sync_state}")
    page.locator("#app-modal-close").click()
    expect(target).to_contain_text("1 synced camera")

    target.get_by_role("button", name="Choose cameras").click()
    modal = page.locator("#app-modal")
    first_checkbox = modal.locator(".frigate-camera-choice").first.get_by_role("checkbox")
    expect(first_checkbox).to_be_checked()
    expect(modal.get_by_role("radio", name="Localhost")).to_be_checked()
    expect(modal.locator(".frigate-camera-stream-url").first).to_contain_text("@localhost:")
    first_checkbox.uncheck()
    with page.expect_response(
        lambda response: response.request.method == "DELETE"
        and "/internal/frigate-targets/synthetic-target/cameras/" in response.url
    ):
        modal.get_by_role("button", name="Sync cameras").click()
    expect(modal.locator(".frigate-camera-state.removed").first).to_have_text(
        "Not synced", timeout=5_000
    )
    expect(modal).to_be_visible()
    page.locator("#app-modal-close").click()
    expect(target).to_contain_text("0 synced cameras")

    target.get_by_role("button", name="More actions for Synthetic Frigate").click()
    expect(page.get_by_role("menuitem", name="Test connection")).to_be_visible()
    expect(page.get_by_role("menuitem", name="Repair sync")).to_be_visible()
    expect(page.get_by_role("menuitem", name="Remove integration")).to_be_visible()
    page.keyboard.press("Escape")

    overflow = page.locator("#settings-view .settings-section").evaluate_all(
        "sections => sections.filter(section => section.getBoundingClientRect().right > window.innerWidth + 0.5).length"
    )
    if overflow:
        raise UiScenarioFailure("Settings section extends beyond the mobile viewport")
    add = page.get_by_role("button", name="Add Frigate")
    add.click()
    expect(page.get_by_role("heading", name="Add Frigate")).to_be_visible()
    expect(page.get_by_label("Frigate API URL")).to_have_value(
        "http://127.0.0.1:5000"
    )
    page.locator("#app-modal-close").click()

    page.get_by_role("link", name="Incidents").click()
    expect(page).to_have_url(re.compile(r"/incidents$"))
    expect(page.locator("#incidents-view")).to_be_visible()
    expect(page.get_by_role("heading", name="Incidents")).to_be_visible()
    expect(page.get_by_role("link", name="Incidents")).to_have_attribute("aria-current", "page")


def assert_local_frigate_discovery(page: Page) -> None:
    page.goto(f"{BASE_URL}/settings/integrations", wait_until="domcontentloaded")
    before = page.request.get(f"{BASE_URL}/internal/frigate-targets").json()["targets"]
    with page.expect_response(lambda response: response.url.endswith("/internal/frigate-discovery"), timeout=20_000) as search:
        page.get_by_role("button", name="Find Frigate", exact=True).click()
    assert search.value.ok
    found = search.value.json()["instances"]
    assert any(item["api_url"] == "http://127.0.0.1:5000" for item in found)
    assert any(item["api_url"] == "http://127.0.0.1:20017" for item in found)
    after = page.request.get(f"{BASE_URL}/internal/frigate-targets").json()["targets"]
    # Background checks can update health timestamps while discovery runs.
    def saved_settings(targets):
        return [{key: item[key] for key in ("target_id", "api_url", "name", "selected_cameras", "address_mode")} for item in targets]
    assert saved_settings(after) == saved_settings(before)
    modal = page.locator("#app-modal")
    row = modal.locator(".frigate-target").filter(has_text="http://127.0.0.1:20017")
    expect(row).to_be_visible()
    row.get_by_role("button", name="Add", exact=True).click()
    expect(page.get_by_label("Frigate API URL")).to_have_value("http://127.0.0.1:20017")
    with page.expect_response(lambda response: response.request.method == "POST" and response.url.endswith("/internal/frigate-targets")) as saved:
        modal.get_by_role("button", name="Connect Frigate").click()
    assert saved.value.status == 201
    target = saved.value.json()["target"]
    try:
        assert target["selected_cameras"] == 0
        with page.expect_response(lambda response: response.url.endswith("/internal/frigate-discovery"), timeout=20_000):
            page.get_by_role("button", name="Find Frigate", exact=True).click()
        expect(modal.locator(".frigate-target").filter(has_text="http://127.0.0.1:20017").get_by_role("button", name="Already added")).to_be_disabled()
        assert modal.evaluate("el => el.getBoundingClientRect().right <= window.innerWidth + 1")
        page.locator("#app-modal-close").click()
    finally:
        response = page.request.delete(
            f"{BASE_URL}/internal/frigate-targets/{target['target_id']}",
            headers={"X-CamAdmiral-Action": "remove-frigate-target"},
        )
        assert response.ok


def main() -> int:
    ARTIFACT_DIR.mkdir(exist_ok=True)
    mode = sys.argv[1] if len(sys.argv) > 1 else None
    if mode not in {None, "identity-history", "direct-rtsp", "frigate-discovery"}:
        raise UiScenarioFailure(f"Unknown browser E2E scenario: {mode}")
    with sync_playwright() as playwright:
        browser = playwright.webkit.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 390, "height": 844},
            device_scale_factor=3,
            is_mobile=True,
            has_touch=True,
            http_credentials={"username": "admin", "password": ADMIN_PASSWORD},
        )
        page = context.new_page()
        try:
            if mode == "identity-history":
                assert_identity_history_details(page, 2)
                print("CamAdmiral identity history browser E2E passed")
                return 0
            if mode == "direct-rtsp":
                assert_direct_rtsp_camera_flow(page)
                print("CamAdmiral direct RTSP browser E2E passed")
                return 0
            if mode == "frigate-discovery":
                assert_local_frigate_discovery(page)
                print("CamAdmiral local Frigate discovery browser E2E passed")
                return 0
            with live_lab_origin() as origin:
                assert_onvif_ptz(page, origin)
            assert_mobile_camera_actions(page)
            assert_downstream_password_masking(page)
            assert_camera_unadopt_block_and_restore(page)
            assert_mobile_settings(page)
        except Exception:
            page.screenshot(
                path=str(ARTIFACT_DIR / "mobile-camera-actions.png"),
                full_page=True,
            )
            raise
        finally:
            context.close()
            browser.close()
        desktop_browser = playwright.webkit.launch(headless=True)
        desktop_context = desktop_browser.new_context(
            viewport={"width": 1440, "height": 900},
            http_credentials={"username": "admin", "password": ADMIN_PASSWORD},
        )
        desktop_page = desktop_context.new_page()
        try:
            assert_desktop_stream_layout(desktop_page)
        except Exception:
            desktop_page.screenshot(
                path=str(ARTIFACT_DIR / "desktop-stream-layout.png"),
                full_page=True,
            )
            raise
        finally:
            desktop_context.close()
            desktop_browser.close()
    print("CamAdmiral browser E2E passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
