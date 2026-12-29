from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class DiscoveryUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = (ROOT / "camadmiral" / "index.html").read_text(encoding="utf-8")

    def test_import_submission_retries_only_busy_without_changing_selection(self) -> None:
        node = shutil.which('node')
        if node is None:
            self.skipTest('Node.js is not installed')
        start = self.html.index('    async function postFrigateImportWhenAvailable(')
        end = self.html.index('\n    }', start) + len('\n    }')
        helper = self.html[start:end]
        script = r"""
const assert = require('node:assert/strict');
async function check(responses, {abort = false, timeout = false} = {}) {
  let active = true, now = 0, calls = [], waits = 0;
  const performance = {now: () => now};
  const setTimeout = (callback, delay) => {now += timeout ? 90000 : delay; callback();};
  const fetch = async (url, options) => {
    calls.push({url, ...options});
    const [status, value] = responses[Math.min(calls.length - 1, responses.length - 1)];
    return {status, ok: status < 300, json: async () => value};
  };
HELPER
  const payload = {selected: ['synthetic-pending'], keep_existing: [], allow_restart: true};
  let result, error;
  try {result = await postFrigateImportWhenAvailable('/synthetic/import/job', payload,
    () => active, () => {waits++; if (abort) active = false;});} catch (failure) {error = failure;}
  for (const call of calls) assert.deepEqual(JSON.parse(call.body), payload);
  return {result, error, calls, waits};
}
(async () => {
  const busy = [409, {status: 'sync_busy'}], accepted = [202, {id: 'synthetic-job', status: 'running'}];
  let value = await check([busy, accepted]);
  assert.equal(value.calls.length, 2); assert.equal(value.result.id, 'synthetic-job'); assert.equal(value.waits, 1);
  for (const denied of [[403, {status: 'authorization_required'}], [409, {status: 'restart_confirmation_required'}]]) {
    value = await check([denied]); assert.equal(value.calls.length, 1); assert(value.error); assert.equal(value.waits, 0);
  }
  value = await check([busy], {abort: true}); assert.equal(value.calls.length, 1); assert(value.error);
  value = await check([busy], {timeout: true}); assert.equal(value.calls.length, 2); assert(value.error);
})().catch(error => {console.error(error); process.exitCode = 1;});
""".replace('HELPER', helper)
        completed = subprocess.run([node, '-'], input=script, text=True, capture_output=True)
        self.assertEqual(0, completed.returncode, completed.stderr)

    def test_inline_javascript_parses(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js is not installed")
        script = self.html.split("<script>", 1)[1].split("</script>", 1)[0]
        completed = subprocess.run(
            [node, "--check", "-"],
            input=script,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_direct_rtsp_camera_entry_is_separate_from_network_discovery(self) -> None:
        self.assertIn("Add RTSP camera", self.html)
        self.assertIn("Camera name", self.html)
        self.assertIn("Validate and adopt", self.html)
        self.assertIn("directRtspSource", self.html)
        self.assertIn('fetch("/internal/cameras/rtsp"', self.html)
        self.assertNotIn('fetch("/internal/discovery/address"', self.html)

    def test_header_and_browser_tab_use_the_app_icon(self) -> None:
        self.assertIn('<link rel="icon" type="image/png" href="/app-icon.png">', self.html)
        self.assertIn('<link rel="apple-touch-icon" href="/app-icon.png">', self.html)
        self.assertIn('class="app-brand"', self.html)
        self.assertIn('class="app-brand" href="/" aria-label="CamAdmiral dashboard"', self.html)
        self.assertIn('<img src="/app-icon.png" alt=""', self.html)

    def test_dashboard_scan_action_expands_inline_status_and_diagnostics(self) -> None:
        self.assertIn('class="primary-nav"', self.html)
        self.assertIn('class="dashboard-actions"', self.html)
        self.assertNotIn('class="dashboard-controls"', self.html)
        self.assertNotIn('class="scan-status"', self.html)
        self.assertNotIn('<h2 class="dashboard-title">Cameras</h2>', self.html)
        self.assertIn('id="show-add-rtsp" type="button" aria-controls="manual-card" aria-expanded="false">Add RTSP camera</button>', self.html)
        self.assertIn('<button id="scan" type="button" aria-controls="scan-card" aria-expanded="false">Scan network</button>', self.html)
        self.assertIn('<button id="scan-start" type="button">Scan network</button>', self.html)
        self.assertEqual(self.html.count('id="error"'), 1)
        self.assertIn('id="scan-card" aria-labelledby="scan-card-title" hidden', self.html)
        self.assertIn('id="manual-card" aria-labelledby="manual-card-title" hidden', self.html)
        self.assertNotIn('openAppModal("scan"', self.html)
        self.assertNotIn('openAppModal("manual"', self.html)
        self.assertIn('scanStartButton.addEventListener("click", async () =>', self.html)
        self.assertIn('function scanStatusLabel(data)', self.html)
        self.assertNotIn('Last scan:', self.html)
        self.assertNotIn('complete: "Scan complete"', self.html)
        self.assertIn(".primary-nav a[aria-current=\"page\"]", self.html)
        self.assertIn("justify-content: flex-end; gap: 8px; margin-bottom: 16px", self.html)
        self.assertIn("width: 140px; min-height: 38px", self.html)
        self.assertIn('id="scan-network-list"', self.html)
        self.assertIn('id="scan-network-input"', self.html)
        self.assertIn('id="scan-network-add-toggle"', self.html)
        self.assertIn('aria-label="Add subnet"', self.html)
        self.assertIn('id="scan-network-add" hidden', self.html)
        self.assertNotIn('id="scan-networks-save"', self.html)
        self.assertNotIn('id="scan-networks-title"', self.html)
        self.assertNotIn('Custom private subnets can include', self.html)
        self.assertIn('id="scan-results" aria-labelledby="scan-results-title" hidden', self.html)
        self.assertIn('id="scan-run-status" hidden', self.html)
        self.assertIn('resetScanPresentation()', self.html)
        self.assertIn('scanPanelScanId = activeState?.scan_id || null', self.html)
        self.assertIn('fetch("/internal/discovery/networks"', self.html)
        self.assertIn('"X-CamAdmiral-Action": "save-discovery-networks"', self.html)
        self.assertIn('<details class="scan-log-details" id="scan-log-details">', self.html)
        self.assertIn('<summary>Logs <span id="scan-log-count"></span></summary>', self.html)
        self.assertNotIn('<details class="scan-log-details" id="scan-log-details" open>', self.html)
        self.assertNotIn('excluded', self.html.lower())
        self.assertNotIn('Custom · routed unicast', self.html)
        self.assertNotIn('"Scan again"', self.html)
        self.assertNotIn('Restore detected subnet', self.html)
        self.assertIn('checkbox.type = "checkbox"', self.html)
        self.assertIn('checkbox.checked = selectedDiscoverySubnets.has(cidr)', self.html)
        self.assertIn('Auto-discovered on ${network.interface || "network interface"}', self.html)
        self.assertIn('"Custom added"', self.html)
        self.assertIn('if (network.source === "custom")', self.html)
        self.assertIn('scanNetworkAddToggle.addEventListener("click", () =>', self.html)
        self.assertLess(self.html.index('id="scan-network-list"'), self.html.index('id="scan-network-add-toggle"'))
        self.assertIn('await saveDiscoveryNetworks(previousConfiguration, previousSubnets)', self.html)
        self.assertIn('custom_subnets: discoveryNetworkConfiguration', self.html)
        self.assertIn('.scan-action #scan-start { min-height: 40px; }', self.html)
        self.assertIn('id="scan-network-progress"', self.html)
        self.assertIn('function renderScanNetworkProgress(networks = [])', self.html)
        self.assertIn('scanResults.hidden = false', self.html)
        self.assertIn('setText(stateLabel, "Scan complete")', self.html)
        self.assertIn('const busyChanged = busy !== active', self.html)
        self.assertIn('if (busyChanged && discoveryNetworkConfiguration.length) renderDiscoveryNetworks()', self.html)
        self.assertNotIn('id="scanner-progress"', self.html)

    def test_custom_subnet_is_validated_before_it_enters_the_list(self) -> None:
        self.assertIn('function privateIpv4Cidr(value)', self.html)
        self.assertIn('usableHosts > maxCustomScanHosts', self.html)
        self.assertIn('Custom subnets are limited to ${maxCustomScanHosts.toLocaleString()}.', self.html)
        self.assertIn('cidr = privateIpv4Cidr(scanNetworkInput.value)', self.html)

    def test_frigate_full_sync_failure_shows_stage_resource_and_code(self) -> None:
        self.assertIn("function frigateFailureDetail(result, fallback)", self.html)
        self.assertIn('parts.push(`Stage: ${stages[result.stage] || result.stage}.`)', self.html)
        self.assertIn('parts.push(`Resource: ${result.resource}.`)', self.html)
        self.assertIn('parts.push(`Code: ${result.status}.`)', self.html)
        self.assertIn('verify_stream_configuration: "verify stale stream configuration"', self.html)
        self.assertIn('verify_runtime_cleanup: "verify stale live streams"', self.html)
        self.assertIn('"frigate-target-error"', self.html)
        self.assertIn("setText(errorDetail, error.message)", self.html)

    def test_pasted_rtsp_credentials_are_removed_from_visible_source(self) -> None:
        self.assertIn('source.username = ""', self.html)
        self.assertIn('source.password = ""', self.html)
        self.assertIn("input.value = source.toString()", self.html)
        self.assertIn("directRtspUsername.value = source.username", self.html)
        self.assertIn("directRtspPassword.value = source.password", self.html)

    def test_direct_rtsp_password_toggle_is_centered_in_the_input(self) -> None:
        self.assertIn(
            'Password<span class="password-control"><input id="direct-rtsp-password"',
            self.html,
        )
        self.assertIn(
            'id="direct-rtsp-password-toggle" type="button" aria-label="Show password"><svg',
            self.html,
        )
        self.assertNotIn(".direct-rtsp-password .password-toggle", self.html)

    def test_direct_rtsp_rows_hide_discovery_only_controls(self) -> None:
        self.assertIn('device.camera_origin === "direct" ? "Direct RTSP"', self.html)
        self.assertIn('if (device.camera_origin !== "direct" || device.mac || device.onvif?.endpoint_reference) addIdentityHistory', self.html)
        self.assertIn('device.camera_origin === "direct"\n              ? "CamAdmiral will remove this RTSP camera', self.html)
        self.assertIn('? [["HOST", device.ip || "-", false]]', self.html)

    def test_discovery_has_no_persistent_ignore_controls(self) -> None:
        self.assertNotIn('id="show-ignored"', self.html)
        self.assertNotIn("setCandidateIgnored", self.html)

    def test_phone_layout_replaces_wide_rows_with_compact_cards(self) -> None:
        self.assertIn("tbody tr.camera-row", self.html)
        self.assertIn('grid-template-areas: "preview identity" "preview status" "action action"', self.html)
        self.assertIn("grid-template-rows: 40px 30px 72px", self.html)
        self.assertIn("height: 190px; min-height: 190px; max-height: 190px", self.html)
        self.assertIn("grid-template-columns: 1fr 1fr", self.html)
        self.assertIn(".action-stack .row-action { min-width: 0; min-height: 32px", self.html)
        self.assertIn("camera-mobile-ip", self.html)
        self.assertIn(".preview-cell { width: 78px; height: 58px; }", self.html)
        self.assertIn(".camera-model { display: none; }", self.html)
        self.assertIn("thead { display: none; }", self.html)

    def test_phone_camera_name_editor_does_not_use_vertical_flex_basis(self) -> None:
        self.assertIn(".camera-management .setup-field { flex: none;", self.html)
        self.assertIn("grid-template-columns: minmax(0, 1fr) auto auto", self.html)

    def test_camera_rows_are_fixed_and_long_values_are_clipped(self) -> None:
        self.assertIn(".camera-row { height: 76px; }", self.html)
        self.assertIn("text-overflow: ellipsis", self.html)
        self.assertIn("node.title = value", self.html)
        self.assertIn('row.className = `camera-row ${status.key}`', self.html)

    def test_desktop_camera_columns_size_from_their_content(self) -> None:
        self.assertIn("table-layout: auto", self.html)
        self.assertNotIn("<colgroup>", self.html)

    def test_summary_counts_filter_camera_rows(self) -> None:
        self.assertIn('class="camera-list-surface" aria-label="Camera list"', self.html)
        self.assertIn(".camera-list-surface {", self.html)
        self.assertIn("padding: 12px 14px; border-bottom:", self.html)
        self.assertIn('data-camera-filter="all"', self.html)
        self.assertIn('data-camera-filter="online"', self.html)
        self.assertIn('data-camera-filter="offline"', self.html)
        self.assertIn('data-camera-filter="blocked"', self.html)
        self.assertIn("let cameraFilter = null", self.html)
        self.assertIn("function cameraConnectivity(device)", self.html)
        self.assertIn("const visibleDevices = devices.filter(device => !device.blocked)", self.html)
        self.assertIn('if (cameraFilter === "blocked") return Boolean(device.blocked)', self.html)
        self.assertIn("return !cameraFilter || cameraConnectivity(device) === cameraFilter", self.html)
        self.assertNotIn("!cameraFilter || device.status === cameraFilter", self.html)
        self.assertIn("updateSummaryCounts();", self.html)
        self.assertIn('cameraFilter = requested === "all" || cameraFilter === requested ? null : requested', self.html)
        self.assertIn('button.classList.toggle("selected", selected)', self.html)

    def test_camera_lifecycle_actions_are_grouped_without_hiding_primary_actions(self) -> None:
        self.assertIn('addText(actionStack, "button", "row-action", "Details")', self.html)
        self.assertIn('addText(actionStack, "button", "row-action", "Streams")', self.html)
        self.assertIn('addText(actionStack, "button", "row-action overflow-action", "⋯")', self.html)
        self.assertIn('id="camera-action-menu" role="menu"', self.html)
        self.assertIn('more.setAttribute("aria-haspopup", "menu")', self.html)
        self.assertNotIn('openAppModal("actions"', self.html)
        self.assertIn('addCameraMenuAction("Unadopt"', self.html)
        self.assertIn('headers: {"X-CamAdmiral-Action": "unadopt-camera"}', self.html)
        self.assertIn('addCameraMenuAction("Block device"', self.html)
        self.assertIn('headers: {"X-CamAdmiral-Action": "block-camera"}', self.html)
        self.assertIn('addText(actionStack, "button", "row-action", "Unblock")', self.html)

    def test_camera_alerts_can_be_silenced_from_action_menu(self) -> None:
        self.assertIn('silenced ? "Unsilence alerts" : "Silence alerts"', self.html)
        self.assertIn('"X-CamAdmiral-Action": "set-camera-notifications"', self.html)
        self.assertIn("body: JSON.stringify({silenced})", self.html)
        self.assertIn('device.adoption?.notifications_silenced ? "Alerts silenced" : null', self.html)

    def test_new_camera_disable_action_is_not_offered(self) -> None:
        self.assertNotIn('"Disable camera"', self.html)
        self.assertIn('addCameraMenuAction("Enable camera"', self.html)
        self.assertIn("disabled by an earlier CamAdmiral version", self.html)

    def test_every_frigate_target_offers_camera_selection(self) -> None:
        self.assertIn('addText(actions, "button", "row-action", "Choose cameras")', self.html)
        self.assertIn("openFrigateCameraChooser(target, chooseCameras)", self.html)
        self.assertNotIn("No CamAdmiral cameras synced yet.", self.html)
        self.assertNotIn('addText(actions, "button", "row-action", "View cameras")', self.html)

    def test_camera_details_render_in_a_modal_not_in_table_rows(self) -> None:
        self.assertIn('id="app-modal" role="dialog"', self.html)
        self.assertIn('openAppModal("camera"', self.html)
        self.assertNotIn("detail-row", self.html)
        self.assertNotIn("detailCell.colSpan", self.html)

    def test_connectivity_is_one_compact_stacked_column(self) -> None:
        self.assertIn("<th>Connectivity</th>", self.html)
        self.assertNotIn('data-sort="ip"', self.html)
        self.assertNotIn('data-sort="mac"', self.html)
        self.assertNotIn('data-sort="onvif"', self.html)
        self.assertNotIn('data-sort="rtsp"', self.html)
        self.assertIn('"connectivity-cell"', self.html)
        self.assertIn('["IP", device.ip || "-", false]', self.html)
        self.assertIn('["MAC", device.mac || "-", false]', self.html)
        self.assertIn('"connectivity-protocols"', self.html)
        self.assertIn('addText(protocols, "span", "protocol-badge", "ONVIF")', self.html)
        self.assertIn('addText(protocols, "span", "protocol-badge", "RTSP")', self.html)
        self.assertNotIn('["ONVIF", device.onvif?.service_urls?.length ? "Available"', self.html)
        self.assertNotIn('["RTSP", device.rtsp?.length ? "Available"', self.html)

    def test_table_recent_view_uses_only_the_cached_thumbnail_endpoint(self) -> None:
        self.assertIn("<th>Recent view</th>", self.html)
        self.assertIn('"preview-cell"', self.html)
        self.assertIn("/thumbnail.jpg?captured=", self.html)
        self.assertIn("device.adoption?.camera_uuid && device.adoption.thumbnail_captured_at", self.html)
        self.assertIn("device.adoption?.thumbnail_captured_at", self.html)
        self.assertNotIn("/snapshot.jpg`;\n          previewCell", self.html)
        self.assertIn('image.loading = "lazy"', self.html)
        self.assertNotIn("image.hidden = true", self.html)
        self.assertIn('image.classList.add("ready")', self.html)
        self.assertIn('const livePreview = Boolean(device.adoption?.camera_uuid', self.html)
        self.assertIn('addText(preview, livePreview ? "button" : "div", "preview-cell", "")', self.html)
        self.assertIn('previewCell.addEventListener("click", () => showLiveView', self.html)

    def test_unadopted_cameras_have_separate_details_and_adopt_actions(self) -> None:
        self.assertIn('addText(actionStack, "button", "row-action", "Details")', self.html)
        self.assertIn('addText(actionStack, "button", "row-action", "Adopt")', self.html)
        self.assertIn("function discoveredCameraDetails(device)", self.html)
        self.assertIn("async function openCameraAdoption(device, trigger = null)", self.html)
        self.assertIn('openAppModal("adopt"', self.html)
        self.assertIn('? adoptionDetails(device)', self.html)

    def test_adoption_modal_is_compact_and_owns_camera_inspection(self) -> None:
        self.assertIn('openAppModal("adopt", `Adopt ${device.display_name || device.ip}`, adoptionDetails(device), trigger, "compact")', self.html)
        self.assertIn('addAdoptionProgress(wrapper, "Checking camera connectivity...")', self.html)
        self.assertIn('"Enter the camera credentials to continue."', self.html)
        self.assertNotIn('const connect = addDetailSection(wrapper, "Adopt camera")', self.html)

    def test_adopted_camera_details_use_saved_data_while_offline(self) -> None:
        self.assertIn("function savedAdoptionInspection(adoption)", self.html)
        self.assertIn("const adoption = device.adoption || result?.adoption", self.html)
        self.assertIn('result = savedAdoptionInspection(adoption)', self.html)
        self.assertIn("device.adoption ? inspectionDetails(device) : discoveredCameraDetails(device)", self.html)

    def test_camera_details_show_persistent_identity_periods(self) -> None:
        self.assertIn('addDetailSection(parent, "Identity history", note)', self.html)
        self.assertIn("addIdentityHistory(wrapper, adoption)", self.html)
        self.assertIn("loadCameraIdentityHistory(device)", self.html)
        self.assertIn("IP address", self.html)
        self.assertIn("MAC address", self.html)
        self.assertIn("ONVIF identity", self.html)
        self.assertIn("Until current", self.html)
        self.assertIn("identity-current", self.html)

    def test_detail_popups_share_modal_shell_and_disable_uses_custom_confirmation(self) -> None:
        self.assertGreaterEqual(self.html.count('class="modal-backdrop'), 3)
        self.assertIn('openAppModal("camera"', self.html)
        self.assertIn('openAppModal("streams"', self.html)
        self.assertNotIn('openAppModal("manual"', self.html)
        self.assertNotIn('openAppModal("scan"', self.html)
        self.assertIn('id="confirm-modal" role="alertdialog"', self.html)
        self.assertNotIn("window.confirm", self.html)

    def test_live_view_opens_from_the_recent_screenshot_without_a_duplicate_action(self) -> None:
        self.assertNotIn('addText(actionStack, "button", "row-action", "Live")', self.html)
        self.assertIn('previewCell.addEventListener("click", () => showLiveView', self.html)
        self.assertNotIn("function addLiveViewAction", self.html)

    def test_streams_have_a_separate_table_action_and_modal(self) -> None:
        self.assertIn('addText(actionStack, "button", "row-action", "Streams")', self.html)
        self.assertIn("function openCameraStreams(device, trigger = null)", self.html)
        self.assertIn('openAppModal("streams", title, streamDetails(device), trigger, "wide")', self.html)
        self.assertIn('appModalKind === "streams"', self.html)
        self.assertIn("function streamDetails(device)", self.html)
        self.assertIn("addAvailability(wrapper, device, adoption)", self.html)

    def test_live_view_has_no_jumping_native_timeline(self) -> None:
        self.assertIn('id="live-video" aria-label="Live camera view" autoplay muted playsinline>', self.html)
        self.assertNotIn('playsinline controls', self.html)
        self.assertIn('id="live-fullscreen"', self.html)
        self.assertIn("frame.requestFullscreen()", self.html)
        self.assertNotIn('id="ptz-toggle"', self.html)
        self.assertIn('</div>\n        <div class="ptz-console"', self.html)

    def test_camera_details_are_grouped_into_compact_sections(self) -> None:
        self.assertIn("addCameraManagement(summary, device, adoption)", self.html)
        self.assertNotIn('addDetailSection(wrapper, "Camera settings")', self.html)
        self.assertIn('addDetailSection(wrapper, "Streams", streamCount)', self.html)
        self.assertIn('addDetailSection(wrapper, "Integrations"', self.html)
        self.assertIn("connection-details", self.html)
        self.assertNotIn("camera-facts", self.html)

    def test_downstream_urls_are_selectable_single_line_scrollers(self) -> None:
        self.assertIn('const downstreamPasswordMask = "********"', self.html)
        self.assertIn("let mediaHost = null", self.html)
        self.assertIn("if (result.lan_host) mediaHost = result.lan_host", self.html)
        self.assertIn('function downstreamUrl(streamKey, maskPassword = false, addressMode = "lan")', self.html)
        self.assertIn('addressMode === "localhost" ? "localhost" : mediaHost', self.html)
        self.assertIn("if (!selectedHost) return null", self.html)
        self.assertNotIn("let mediaHost = window.location.hostname", self.html)
        self.assertIn("downstreamUrl(managed.stream_key, true, addressMode)", self.html)
        self.assertIn(': displayUrl || (managed ?', self.html)
        self.assertIn('const urlText = addText(row, "div", "downstream-url", value)', self.html)
        self.assertIn("urlText.title = displayUrl", self.html)
        self.assertIn('copy.addEventListener("click", () => copyText(url, copy))', self.html)
        self.assertNotIn("urlText.title = url", self.html)
        self.assertNotIn('`Downstream URL: ${url}`', self.html)
        self.assertIn("urlText.tabIndex = 0", self.html)
        self.assertIn(".stream-access { grid-column: 2; grid-row: 1 / span 2; min-width: 0;", self.html)
        self.assertIn("overflow-x: auto; overflow-y: hidden", self.html)
        self.assertIn("user-select: text; white-space: nowrap", self.html)

    def test_camera_source_is_stacked_under_downstream_with_masked_password(self) -> None:
        self.assertIn('const metadata = addText(row, "div", "profile-metadata", "")', self.html)
        self.assertIn('addText(metadata, "div", "profile-specs", specifications)', self.html)
        self.assertIn("addCameraSource(endpoint, profile.uri, cameraUuid, managed?.stream_uuid)", self.html)
        self.assertIn('"Camera source URL"', self.html)
        self.assertIn("url.password = downstreamPasswordMask", self.html)
        self.assertNotIn("Show camera source", self.html)
        self.assertIn('addText(metadata, "div", `media-state', self.html)
        self.assertNotIn('addText(endpoint, "div", `media-state', self.html)

    def test_stream_roles_use_enabled_stream_dropdowns(self) -> None:
        self.assertIn('"details", "detail-section stream-roles"', self.html)
        self.assertIn('rolesSection.open = Boolean(draft.rolesExpanded)', self.html)
        self.assertIn('for (const role of ["record", "detect"])', self.html)
        self.assertIn('if (!draft.enabled.includes(stream.stream_uuid)) continue;', self.html)
        self.assertIn('select.append(new Option(optionLabel, stream.stream_uuid))', self.html)
        self.assertIn('draft.roles[role] = select.value', self.html)

    def test_adopted_cameras_sort_before_unadopted_in_both_directions(self) -> None:
        self.assertIn('const adoptionOrder = Number(Boolean(right.adoption)) - Number(Boolean(left.adoption))', self.html)
        self.assertIn('if (adoptionOrder) return adoptionOrder;', self.html)

    def test_stream_rows_keep_metadata_clear_of_long_profile_names(self) -> None:
        self.assertIn("grid-template-columns: minmax(260px, .9fr) minmax(360px, 1.6fr)", self.html)
        self.assertIn(".profile-name { color: #e0eaf0; font-weight: 700; overflow-wrap: anywhere; }", self.html)
        self.assertIn(".stream-access { grid-column: 2; grid-row: 1 / span 2;", self.html)
        self.assertIn(".stream-identity, .profile-metadata, .stream-access { grid-column: 1; grid-row: auto; }", self.html)

    def test_frigate_status_explains_automatic_retry(self) -> None:
        self.assertIn("function frigateSyncError(errorCode)", self.html)
        self.assertIn("Waiting for camera process", self.html)
        self.assertIn("CamAdmiral will retry until its process appears.", self.html)
        self.assertIn("Camera configuration missing", self.html)
        self.assertIn("Detection settings differ", self.html)
        self.assertIn("Runtime stream missing", self.html)
        self.assertIn("const [label, help] = frigateSyncError(targetStatus.error_code)", self.html)
        self.assertIn('"frigate-camera-help", cameraState.help', self.html)
        self.assertIn("Error code: ${errorCode}.", self.html)
        self.assertNotIn("Retry pending", self.html)

    def test_camera_details_show_bounded_availability_views(self) -> None:
        self.assertIn('addDetailSection(parent, "Availability"', self.html)
        self.assertIn('[["24h", "24 hours"], ["7d", "7 days"]]', self.html)
        self.assertIn("availability-block", self.html)
        self.assertIn("availability_percent", self.html)
        self.assertIn("Unknown or disabled", self.html)
        self.assertIn('id="availability-tooltip" role="tooltip"', self.html)
        self.assertIn("showAvailabilityTooltip(block)", self.html)
        self.assertIn("toggleAvailabilityTooltip(block)", self.html)
        self.assertIn("applyAvailabilitySegments(block, bucket)", self.html)
        self.assertIn("availabilitySegmentSummary(bucket)", self.html)
        self.assertIn("Ended ${availabilityState(bucket.state).toLowerCase()}", self.html)
        self.assertNotIn("block.title = description", self.html)

    def test_open_camera_availability_refreshes_without_page_reload(self) -> None:
        self.assertIn("CAMERA_AVAILABILITY_REFRESH_MS = 30000", self.html)
        self.assertIn("function refreshOpenCameraAvailability()", self.html)
        self.assertIn("setInterval(refreshOpenCameraAvailability, CAMERA_AVAILABILITY_REFRESH_MS)", self.html)
        self.assertIn("loadedAt: Date.now()", self.html)

    def test_camera_name_does_not_repeat_adoption_state(self) -> None:
        self.assertNotIn('"Adopted · Disabled" : "Adopted"', self.html)
        self.assertNotIn("adopted-label", self.html)

    def test_runtime_health_uses_role_streams_without_ambiguous_table_idle(self) -> None:
        self.assertIn("const roleStreams = new Set", self.html)
        self.assertIn('label: "not observed"', self.html)
        self.assertNotIn('label: "idle"', self.html)
        self.assertIn("Idle - waiting for a consumer", self.html)

    def test_camera_rows_show_compact_recent_availability(self) -> None:
        self.assertIn("ROW_AVAILABILITY_BLOCKS = 8", self.html)
        self.assertIn("row-availability-strip", self.html)
        self.assertIn("addRowAvailability(statusStack, device)", self.html)
        self.assertIn("Recent camera availability", self.html)
        self.assertIn(".row-availability-block:nth-child(-n+2)", self.html)
        self.assertIn('addText(parent, "button", `${className} ${bucket.state}`', self.html)
        self.assertIn("row-availability-block.selected", self.html)

    def test_health_uses_green_while_brand_controls_keep_teal(self) -> None:
        self.assertIn(".device-status.online, .device-status.healthy { color: #86efac; }", self.html)
        self.assertIn("background: #22c55e", self.html)
        self.assertIn("#scan {", self.html)
        self.assertIn("background: #2dd4bf", self.html)

    def test_primary_navigation_and_settings_subpages_are_persistent(self) -> None:
        self.assertIn('id="nav-dashboard" href="/">Dashboard</a>', self.html)
        self.assertIn('id="nav-incidents" href="/incidents">Incidents', self.html)
        self.assertIn('id="nav-settings" href="/settings/notifications">Settings</a>', self.html)
        self.assertIn('id="incident-count"', self.html)
        self.assertIn('id="incidents-view" hidden', self.html)
        self.assertIn('id="settings-view" hidden', self.html)
        self.assertIn('href="/settings/notifications">Notifications</a>', self.html)
        self.assertIn('href="/settings/integrations">Integrations</a>', self.html)
        self.assertIn('id="telegram-settings-body"', self.html)
        self.assertIn('id="frigate-targets"', self.html)
        self.assertIn('openAppModal("frigate"', self.html)
        self.assertIn('"http://127.0.0.1:5000"', self.html)
        self.assertIn('"http://frigate.local:5000"', self.html)
        self.assertIn("CamAdmiral will make privileged Frigate API requests to this URL.", self.html)
        self.assertNotIn("Sync adopted cameras", self.html)
        self.assertNotIn("sync_cameras", self.html)
        self.assertNotIn('id="show-notifications"', self.html)
        self.assertIn("Paste token from BotFather", self.html)
        self.assertIn("Open Telegram", self.html)
        self.assertIn('autocomplete = "off"', self.html)
        self.assertNotIn('"Telegram alerts"', self.html)
        self.assertNotIn("enabled.checked", self.html)
        self.assertIn("const body = {enabled: true}", self.html)

    def test_frigate_sync_repair_is_one_confirmed_overflow_action(self) -> None:
        self.assertIn('addCameraMenuAction("Repair sync"', self.html)
        self.assertIn('/full-sync`, {cache: "no-store"}', self.html)
        self.assertIn('"X-CamAdmiral-Action": "full-sync-frigate-target"', self.html)
        self.assertIn("Other Frigate cameras and streams will not be changed.", self.html)
        self.assertIn("No stale CamAdmiral resources were found.", self.html)
        self.assertNotIn('addText(actions, "button", "row-action", "Full sync now")', self.html)

    def test_frigate_camera_selection_is_owned_by_integration_settings(self) -> None:
        self.assertIn("function openFrigateCameraChooser(target, trigger)", self.html)
        self.assertIn('openAppModal("frigate-cameras", `Choose cameras for ${target.name}`', self.html)
        self.assertIn('checkbox.setAttribute("aria-label", `Sync ${device.display_name || "camera"}`)', self.html)
        self.assertIn('addText(actions, "button", "row-action", "Sync cameras")', self.html)
        self.assertIn("addFrigateCameraThumbnail(choice, device)", self.html)
        self.assertIn("/thumbnail.jpg?captured=", self.html)
        self.assertNotIn('"Frigate destinations"', self.html)
        self.assertNotIn("function frigateSyncDetails", self.html)
        self.assertIn("addFrigateStatus(integrations, adoption)", self.html)
        self.assertIn("Choose cameras in Frigate integration settings to add this camera.", self.html)
        self.assertNotIn("Use the Sync action to add this camera.", self.html)
        self.assertIn('"X-CamAdmiral-Action": "sync-frigate-camera"', self.html)
        self.assertIn('"X-CamAdmiral-Action": "remove-frigate-camera"', self.html)
        self.assertIn("CamAdmiral will not restart Frigate", self.html)
        self.assertIn("Restart required", self.html)
        self.assertIn("Test connection from the actions menu", self.html)
        self.assertIn('[["lan", "LAN"], ["localhost", "Localhost"]]', self.html)
        self.assertIn('radio.type = "radio"', self.html)
        self.assertIn("streamAddressModes.set(cameraUuid, value)", self.html)
        self.assertIn('"X-CamAdmiral-Action": "set-camera-stream-address"', self.html)
        self.assertIn("adoption.stream_address_mode || \"lan\"", self.html)
        self.assertNotIn("Localhost works only when Frigate shares the host network.", self.html)
        self.assertIn('"X-CamAdmiral-Action": "set-frigate-target-address"', self.html)
        self.assertIn("const addressMode = frigateChooserAddressMode(state, device)", self.html)
        self.assertIn("addFrigateChooserStreams(identity, state, device)", self.html)
        self.assertNotIn('JSON.stringify({address_mode: device.adoption.stream_address_mode || "lan"})', self.html)
        self.assertNotIn("addressSelect", self.html)

    def test_frigate_maintenance_actions_are_in_overflow_menu(self) -> None:
        self.assertIn('addCameraMenuAction("Test connection"', self.html)
        self.assertIn('addCameraMenuAction("Repair sync"', self.html)
        self.assertIn('addCameraMenuAction("Remove integration"', self.html)
        self.assertNotIn('addText(actions, "button", "row-action", "Test")', self.html)

    def test_bulk_camera_sync_polls_with_per_camera_progress(self) -> None:
        self.assertIn("async function syncFrigateCameraSelection(state)", self.html)
        self.assertIn("const deadline = Date.now() + 35000", self.html)
        self.assertIn("state.cameras = await loadFrigateChooserCameras()", self.html)
        self.assertIn('targetStatus?.status === "applied"', self.html)
        self.assertIn('label: "Still syncing"', self.html)
        self.assertIn("Background retries will continue.", self.html)
        self.assertIn('state.progress.set(device.adoption.camera_uuid, {label: "Removing"', self.html)
        self.assertIn('state.progress.set(device.adoption.camera_uuid, {label: "Syncing"', self.html)
        self.assertIn('addText(status, "span", "inline-spinner", "")', self.html)
        self.assertIn('addText(sync, "span", "inline-spinner", "")', self.html)
        self.assertIn('sync.classList.add("syncing-action")', self.html)
        self.assertIn(".syncing-action { display: inline-flex; align-items: center; gap: 6px; }", self.html)
        self.assertIn("display: inline-block; box-sizing: border-box; width: 14px; height: 14px", self.html)
        self.assertIn('if (appModalKind !== "frigate-cameras") return', self.html)


class PtzConsoleUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = (ROOT / "camadmiral" / "index.html").read_text(encoding="utf-8")
        start = cls.html.index("    let ptzCameraUuid = null;")
        marker = "function ptzStop() {"
        end = cls.html.index("\n    }", cls.html.index(marker, start)) + len("\n    }")
        cls.helper = cls.html[start:end]

    def _run(self, script: str) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js is not installed")
        completed = subprocess.run(
            [node, "-"],
            input=script.replace("HELPER", self.helper),
            text=True,
            capture_output=True,
        )
        self.assertEqual(0, completed.returncode, completed.stderr)

    def test_quick_tap_cannot_let_stop_overtake_move_on_the_wire(self) -> None:
        # A real quick tap: pointerdown then pointerup almost immediately,
        # while the Move request is still in flight. Stop must not even be
        # sent to the network until the Move request has actually completed,
        # or a slow/out-of-order Move could land on the camera after Stop and
        # leave it moving.
        script = """
const assert = require('node:assert/strict');
let resolveMove;
const movePromise = new Promise(resolve => { resolveMove = resolve; });
const calls = [];
const fetch = async (url, options) => {
  const action = options.headers['X-CamAdmiral-Action'];
  calls.push({url, action, body: options.body});
  if (action === 'ptz-move') await movePromise;
  return {ok: true, json: async () => ({status: 'ok'})};
};
let scheduled = null;
const window = {
  setInterval: (fn) => { scheduled = fn; return 1; },
  clearInterval: () => { scheduled = null; },
};
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
HELPER
ptzCameraUuid = 'camera-1';
(async () => {
  ptzMove(1, 0, 0);               // pointerdown
  ptzStop();                      // pointerup, right away (quick tap)
  await tick();                   // let the chain advance far enough to issue Move's fetch
  // Stop must still be waiting behind Move in the chain: only Move's fetch
  // has actually been issued to the network so far.
  assert.equal(calls.length, 1);
  assert.equal(calls[0].action, 'ptz-move');
  resolveMove();
  await ptzRequestChain;
  assert.equal(calls.length, 2);
  assert.equal(calls[1].action, 'ptz-stop');
  assert.equal(scheduled, null); // the renew timer must have been cancelled by Stop
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
        self._run(script)

    def test_closing_the_live_view_mid_move_sends_a_real_stop(self) -> None:
        script = """
const assert = require('node:assert/strict');
const calls = [];
const fetch = async (url, options) => {
  calls.push({url, action: options.headers['X-CamAdmiral-Action']});
  return {ok: true, json: async () => ({status: 'ok'})};
};
let scheduled = null;
const window = {
  setInterval: (fn) => { scheduled = fn; return 1; },
  clearInterval: () => { scheduled = null; },
};
const ptzConsole = {hidden: false};
const ptzPresetSelect = {innerHTML: ''};
HELPER
ptzCameraUuid = 'camera-1';
(async () => {
  ptzMove(0, 1, 0);   // held, moving
  await ptzRequestChain;
  assert.equal(calls.length, 1);
  assert.equal(calls[0].action, 'ptz-move');
  ptzHide();          // live view closed while still "held"
  await ptzRequestChain;
  assert.equal(calls.length, 2);
  assert.equal(calls[1].action, 'ptz-stop');
  assert.equal(ptzCameraUuid, null);
  assert.equal(scheduled, null);
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
        self._run(script)

    def test_stop_button_always_sends_even_when_nothing_is_known_to_be_moving(self) -> None:
        # Per review feedback: Stop must not be skipped just because our own
        # state thinks nothing is moving (e.g. after a prior failed attempt).
        script = """
const assert = require('node:assert/strict');
const calls = [];
const fetch = async (url, options) => {
  calls.push({action: options.headers['X-CamAdmiral-Action']});
  return {ok: true, json: async () => ({status: 'ok'})};
};
const window = {setInterval: () => 1, clearInterval: () => {}};
HELPER
ptzCameraUuid = 'camera-1';
(async () => {
  ptzStop();
  ptzStop();
  await ptzRequestChain;
  assert.equal(calls.length, 2);
  assert(calls.every(call => call.action === 'ptz-stop'));
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
        self._run(script)

    def test_save_first_position_and_ignore_late_camera_responses(self) -> None:
        start = self.html.index("    function ptzAddOption")
        stop = self.html.index("    ptzSave.addEventListener", start)
        self._run("""
const assert = require("node:assert/strict");
let liveSession = 1;
const zoom = {};
const ptzConsole = {querySelector: () => zoom, querySelectorAll: () => []};
const ptzSave = {}, ptzName = {}, ptzSubmit = {}, ptzFeedback = {}, ptzPresetGo = {};
const document = {createElement: () => ({})};
const ptzPresetSelect = {
  options: [], parentElement: {},
  set innerHTML(value) { this.options = []; },
  appendChild(option) { this.options.push(option); }
};
const posts = [];
let limit = 1;
let reply = {token: "new"};
const fetch = async (url, options) => {
  if (!options?.method) return {json: async () => ({
    status: "ok", ptz_available: true, continuous_zoom: false, max_presets: limit, presets: []
  })};
  posts.push(options);
  return new Response(JSON.stringify(reply), {status: reply.token ? 200 : 409});
};
const submit = () => ptzSavePosition({preventDefault() {}});
HELPER
CONTROLS
(async () => {
  await ptzCheckAndShow("first");
  assert.equal(zoom.hidden, true);
  assert.equal(ptzPresetSelect.parentElement.hidden, true);
  assert.equal(ptzSave.hidden, false);
  ptzName.value = " Desk ";
  await Promise.all([submit(), submit()]);
  assert.equal(posts.length, 1);
  assert.equal(posts[0].headers["X-CamAdmiral-Action"], "ptz-save-preset");
  assert.deepEqual(JSON.parse(posts[0].body), {name: "Desk"});
  assert.equal(ptzPresetSelect.value, "new");
  assert.equal(ptzPresetGo.disabled, false);
  assert.equal(ptzSave.hidden, true);
  liveSession++;
  await ptzCheckAndShow("second");
  reply = {status: "duplicate_name"};
  ptzName.value = "Door";
  await submit();
  assert.equal(ptzName.value, "Door");
  assert.equal(ptzPresetSelect.options.length, 0);
  assert.match(ptzFeedback.textContent, /another name/);
  reply = {token: "late"};
  const pending = submit();
  liveSession++;
  limit = 0;
  await ptzCheckAndShow("third");
  await pending;
  assert.equal(ptzPresetSelect.options.length, 0);
  assert.equal(ptzSave.hidden, true);
  assert.equal(ptzConsole.hidden, false);
})().catch(error => { console.error(error); process.exitCode = 1; });
""".replace("CONTROLS", self.html[start:stop]))

    def test_offline_retry_preserves_controls_and_never_replays_actions(self):
        start = self.html.index("    function ptzAddOption")
        stop = self.html.index("    ptzSave.addEventListener", start)
        self._run("""
const assert = require("node:assert/strict");
let liveSession = 1;
const zoom = {}, move = {}, ptzSubmit = {}, ptzSave = {}, ptzName = {}, ptzFeedback = {}, ptzPresetGo = {};
const ptzConsole = {querySelector: () => zoom, querySelectorAll: () => [move]};
const ptzPresetSelect = {options: [], parentElement: {}, set innerHTML(v) {this.options=[];},
                         appendChild(option) {this.options.push(option)}};
const document = {createElement: () => ({})};
const hints = new Map();
const localStorage = {getItem:k=>hints.get(k),setItem:(k,v)=>hints.set(k,v)};
let timer, delay;
const window = {setTimeout(fn,ms) {assert(!timer); timer=fn; delay=ms; return 1;},
  clearTimeout() {timer=null;}, clearInterval() {}, setInterval() {return 2;}};
const tick = async () => {const callback=timer; timer=null; await callback();};
const good = {status:"ok", ptz_available:true, continuous_zoom:false, max_presets:8,
              presets:[{token:"1",name:"Desk"}]};
let result = good;
const posts = [];
const fetch = async (url,options) => {
  if (options?.method) posts.push(options.headers["X-CamAdmiral-Action"]);
  if (!result) throw new Error("disconnected");
  const payload = result;
  return {ok:payload===good, status:payload===good?200:409, clone() {return this;}, json:async()=>payload};
};
HELPER
CONTROLS
(async () => {
  await ptzCheckAndShow("one");
  assert.equal(ptzConsole.hidden,false);
  result={status:"offline",ptz_available:false};
  liveSession++;
  await ptzCheckAndShow("one");
  assert.equal(ptzConsole.hidden,false);
  assert.equal(move.disabled,true);
  assert.equal(zoom.hidden,true);
  assert.match(ptzFeedback.textContent,/reconnect/i);
  const first=delay;
  result=null;
  await tick();
  assert(delay>first);
  for(let i=0;i<6;i++) await tick();
  assert(delay<=30000);
  result=good;
  await tick();
  assert.equal(move.disabled,false);
  assert.equal(ptzPresetSelect.options.length,1);
  assert.equal(zoom.hidden,true);
  assert.deepEqual(posts,[]);
  result=null;
  ptzMove(1,0);
  await ptzRequestChain;
  assert.equal(move.disabled,true);
  assert.equal(ptzHeld,false);
  result=good;
  await tick();
  assert.equal(posts.filter(x=>x==="ptz-move").length,1);
  result={status:"offline",ptz_available:false};
  await ptzCheckAndShow("one");
  assert(timer);
  ptzHide();
  assert(!timer);
  liveSession++;
  result={status:"ptz_unavailable",ptz_available:false};
  await ptzCheckAndShow("two");
  assert.equal(ptzConsole.hidden,true);
  assert(!timer);
})().catch(error => {console.error(error); process.exitCode=1;});
""".replace("CONTROLS", self.html[start:stop]))

    def test_ptz_toolbar_ignores_old_visibility_preference_and_stops_for_fullscreen(self) -> None:
        start = self.html.index("    function ptzAddOption")
        stop = self.html.index("    ptzSave.addEventListener", start)
        self._run("""
const assert = require("node:assert/strict");
const zoom = {}, ptzSubmit = {}, ptzSave = {}, ptzName = {}, ptzFeedback = {}, ptzPresetGo = {};
const ptzConsole = {querySelector: () => zoom, querySelectorAll: () => []};
const ptzPresetSelect = {options: [], parentElement: {}};
const hints = new Map();
const localStorage = {getItem:k=>hints.get(k),setItem:(k,v)=>hints.set(k,v)};
let retry;
const window = {setTimeout(fn) {retry=fn; return 1;}, clearTimeout() {retry=null;}};
const good = {status:"ok", ptz_available:true, continuous_zoom:false, max_presets:8};
let result=good;
const commands = [];
const fetch = async (url, options) => {
  if (options?.method) commands.push(options.headers["X-CamAdmiral-Action"]);
  return {ok:true, json:async()=>result};
};
HELPER
CONTROLS
(async () => {
  hints.set("camadmiral.ptz.one.collapsed","true");
  await ptzCheckAndShow("one");
  assert.equal(ptzConsole.hidden,false);
  ptzEnqueue("ptz/move", "ptz-move", {});
  ptzStopForFullscreen();
  await ptzRequestChain;
  assert.deepEqual(commands,["ptz-stop"]);
  result={status:"offline",ptz_available:false};
  await ptzCheckAndShow("one");
  assert.equal(ptzConsole.hidden,false);
  result=good;
  await retry();
  assert.equal(zoom.hidden,true);
  assert.equal(ptzConsole.hidden,false);
  result={status:"ptz_unavailable",ptz_available:false};
  await ptzCheckAndShow("fixed");
  assert.equal(ptzConsole.hidden,true);
  localStorage.getItem=localStorage.setItem=()=>{throw Error("blocked");};
  result=good;
  await ptzCheckAndShow("private");
  assert.equal(ptzConsole.hidden,false);
})().catch(error=>{console.error(error);process.exitCode=1;});
""".replace("CONTROLS", self.html[start:stop]))

    def test_live_stream_options_handle_missing_disabled_and_duplicate_profiles(self):
        start = self.html.index("    function liveStreamOptions(")
        stop = self.html.index("    function playLiveStream(", start)
        self._run(self.html[start:stop] + """
const assert = require("node:assert/strict");
const profiles = ["a","b","c","d"].map(stream_uuid => ({
  stream_uuid, name:"Wide", uri:"rtsp://example.invalid/stream", width:640, height:480, enabled:true
}));
profiles[0].name="Profile001_SubStream";
profiles[3].enabled=false;
const menu=liveStreamOptions(profiles, "c");
assert.equal(menu.selected, "c");
assert.deepEqual(menu.options.map(o=>o.id), ["a","b","c"]);
assert.equal(menu.options[0].label,"Substream · 640 × 480");
assert.notEqual(menu.options[1].label,menu.options[2].label);
for (const saved of ["d","missing"]) assert.equal(liveStreamOptions(profiles,saved).selected,"");
assert.equal(liveStreamOptions(profiles.slice(0,1),"a").selected,"");
assert.equal(liveStreamOptions([], "a").selected,"");
""")

    def test_stream_switch_stops_previous_profile_before_next_move(self):
        self._run("""
const assert = require("node:assert/strict");
const calls = [];
const fetch = async url => { calls.push(url); return {ok:true}; };
const window = {clearTimeout(){},clearInterval(){},setInterval(){return 1;}};
const ptzConsole = {}, ptzPresetSelect = {};
HELPER
(async () => {
  ptzCameraUuid = "camera";
  ptzView = {ready:true, streamUuid:"old"};
  ptzMove(1,0);
  await ptzRequestChain;
  ptzHide();
  ptzCameraUuid = "camera";
  ptzView = {ready:true, streamUuid:"new"};
  ptzMove(-1,0);
  await ptzRequestChain;
  assert.deepEqual(calls.map(url=>url.split("/ptz/")[1]), [
    "move?stream_uuid=old", "stop?stream_uuid=old", "move?stream_uuid=new"
  ]);
})().catch(error=>{console.error(error);process.exitCode=1;});
""")

    def test_renewals_do_not_pile_up_ahead_of_stop(self) -> None:
        # Several renew ticks firing before any of them reaches the network
        # (a slow camera, or just a short hold) must coalesce to at most one
        # queued renewal, and Stop must invalidate it rather than let it (or
        # several) reach the camera after release.
        script = """
const assert = require('node:assert/strict');
const calls = [];
const fetch = async (url, options) => {
  calls.push({action: options.headers['X-CamAdmiral-Action']});
  return {ok: true, json: async () => ({status: 'ok'})};
};
let scheduled = null;
const window = {
  setInterval: (fn) => { scheduled = fn; return 1; },
  clearInterval: () => { scheduled = null; },
};
HELPER
ptzCameraUuid = 'camera-1';
(async () => {
  ptzMove(1, 0, 0);
  scheduled();
  scheduled();
  scheduled();
  ptzStop();
  await ptzRequestChain;
  assert.deepEqual(calls.map(c => c.action), ['ptz-move', 'ptz-stop']);

  // Finish the initial Move, then release with a renewal queued but not sent.
  // A new hold before the queue drains must not revive the old renewal.
  calls.length = 0;
  ptzMove(1, 0, 0);
  await ptzRequestChain;
  scheduled();
  scheduled();
  scheduled();
  ptzStop();
  ptzMove(-1, 0, 0);
  await ptzRequestChain;
  scheduled();
  scheduled();
  await ptzRequestChain;
  ptzStop();
  await ptzRequestChain;
  assert.deepEqual(calls.map(c => c.action),
    ['ptz-move', 'ptz-stop', 'ptz-move', 'ptz-move', 'ptz-stop']);
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
        self._run(script)

    def test_move_includes_camera_side_timeout_and_renews_while_held(self) -> None:
        self.assertIn("PTZ_RENEW_INTERVAL_MS = 1200", self.html)
        self.assertIn("ptzRenewTimer = window.setInterval(() => { if (ptzHeld) ptzSendMove(true); }, PTZ_RENEW_INTERVAL_MS);", self.html)
        self.assertIn("move_timeout_seconds=PTZ_MOVE_TIMEOUT_SECONDS", (ROOT / "camadmiral" / "app.py").read_text(encoding="utf-8"))

    def test_presets_endpoint_keeps_movement_controls_when_presets_are_unsupported(self) -> None:
        self.assertIn('if (view !== ptzView || ptzCameraUuid !== cameraUuid) return;', self.html)
        self.assertIn('if (!result?.ptz_available)', self.html)
        self.assertIn("ptzPresetSelect.disabled = !hasPresets;", self.html)
        app_py = (ROOT / "camadmiral" / "app.py").read_text(encoding="utf-8")
        self.assertIn('"ptz_available": True, "presets": []', app_py)
        self.assertIn('"ptz_available": False', app_py)


if __name__ == "__main__":
    unittest.main()
