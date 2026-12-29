import copy
import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch

import yaml

from camadmiral.frigate import (
    FrigateApiError,
    FrigateClient,
    FrigateTarget,
    _actual_mismatch,
    _empty_top_level_mapping,
    _wait_for_camera_state,
    desired_camera,
    frigate_camera_configuration,
    full_sync_frigate,
    full_sync_preview,
    frigate_camera_key,
    frigate_restart_required,
    load_frigate_targets,
    media_host_from_inventory,
    media_host_for_mode,
    normalize_frigate_api_url,
    reconcile_frigate,
    remove_frigate_camera,
)
from camadmiral.media import ProbeResult
from camadmiral.storage import CameraRepository


class FakeFrigateClient:
    def __init__(self, target: FrigateTarget):
        self.target = target
        self.current_config = {"version": "0.17-0", "cameras": {}}
        self.current_raw_paths = {"cameras": {}, "go2rtc": {"streams": {}}}
        self.current_raw_config = {"cameras": {}, "go2rtc": {"streams": {}}}
        self.current_runtime = {}
        self.current_stats = {}
        self.capability_checks = 0
        self.config_writes = []
        self.restart_config_writes = []
        self.runtime_writes = []
        self.runtime_deletes = []
        self.runtime_delete_failures = {}
        self.runtime_enabled = {}
        self.restart_calls = 0
        self.retain_removed_camera_stats = False
        self.drop_add_events = 0
        self.operations = []
        self.raw_config_saves = []

    def capabilities(self) -> None:
        self.capability_checks += 1

    def config(self):
        return self.current_config

    def raw_paths(self):
        return self.current_raw_paths

    def raw_config(self):
        raw_config = copy.deepcopy(self.current_raw_config)
        for key, camera in self.current_raw_paths["cameras"].items():
            self._merge(raw_config["cameras"].setdefault(key, {}), camera)
        raw_config["go2rtc"]["streams"] = copy.deepcopy(
            self.current_raw_paths["go2rtc"]["streams"]
        )
        return raw_config

    def raw_config_text(self):
        return yaml.safe_dump(self.raw_config(), sort_keys=False)

    def save_raw_config(self, raw_config):
        self.operations.append(("save_raw_config",))
        self.raw_config_saves.append(raw_config)
        parsed = yaml.safe_load(raw_config)
        self.current_raw_config = copy.deepcopy(parsed)
        self.current_raw_paths["cameras"] = copy.deepcopy(parsed.get("cameras", {}))
        self.current_raw_paths["go2rtc"]["streams"] = copy.deepcopy(
            parsed.get("go2rtc", {}).get("streams", {})
        )

    def runtime_streams(self):
        return self.current_runtime

    def recordings_since(self, key, since):
        return [{'start_time': since, 'end_time': since + 3, 'segment_size': 1}]

    def stats(self):
        return self.current_stats

    def set_runtime_camera_enabled(self, key, enabled):
        self.operations.append(("set_runtime_camera_enabled", key, enabled))
        self.current_config["cameras"][key]["enabled"] = enabled
        self.runtime_enabled[key] = enabled

    def set_config(self, config_data, *, update_topic=None, requires_restart=False):
        self.operations.append(("set_config", config_data))
        self.config_writes.append((config_data, update_topic))
        if requires_restart:
            self.restart_config_writes.append(config_data)
        for key, update in config_data.get("cameras", {}).items():
            if update is None or update == "":
                self.current_raw_paths["cameras"].pop(key, None)
                self.current_raw_config["cameras"].pop(key, None)
                if not requires_restart or update_topic is not None:
                    self.current_config["cameras"].pop(key, None)
                    if not self.retain_removed_camera_stats:
                        self.current_stats.pop(key, None)
                    self.runtime_enabled.pop(key, None)
                continue
            camera = self.current_config["cameras"].setdefault(key, {})
            self._merge(camera, update)
            raw_camera = self.current_raw_config["cameras"].setdefault(key, {})
            self._merge(raw_camera, update)
            if "ffmpeg" in update:
                self.current_raw_paths["cameras"][key] = {
                    "ffmpeg": {
                        "inputs": [
                            {"path": item["path"], "roles": item["roles"]}
                            for item in camera["ffmpeg"]["inputs"]
                        ]
                    }
                }
            if update_topic == f"config/cameras/{key}/add":
                if self.drop_add_events:
                    self.drop_add_events -= 1
                else:
                    self.runtime_enabled[key] = camera.get("enabled", True)
                    self.current_stats[key] = {"camera_fps": 5.0}
            elif update_topic == f"config/cameras/{key}/enabled":
                self.runtime_enabled[key] = bool(update["enabled"])
        for key, update in config_data.get("go2rtc", {}).get("streams", {}).items():
            if update is None or update == "":
                self.current_raw_paths["go2rtc"]["streams"].pop(key, None)
                self.current_raw_config["go2rtc"]["streams"].pop(key, None)
            else:
                self.current_raw_paths["go2rtc"]["streams"][key] = update
                self.current_raw_config["go2rtc"]["streams"][key] = update

    @classmethod
    def _merge(cls, current, update):
        for key, value in update.items():
            if value == "":
                current.pop(key, None)
            elif isinstance(value, dict) and isinstance(current.get(key), dict):
                cls._merge(current[key], value)
            else:
                current[key] = value

    def set_runtime_stream(self, stream_name, source):
        self.operations.append(("set_runtime_stream", stream_name))
        self.runtime_writes.append((stream_name, source))
        self.current_runtime[stream_name] = {"producers": []}

    def delete_runtime_stream(self, stream_name):
        self.operations.append(("delete_runtime_stream", stream_name))
        self.runtime_deletes.append(stream_name)
        if self.runtime_delete_failures.get(stream_name) == "before":
            raise FrigateApiError(
                "request_rejected",
                upstream_status=400,
                upstream_detail="synthetic rejection",
            )
        self.current_runtime.pop(stream_name, None)
        if self.runtime_delete_failures.get(stream_name) == "after":
            raise FrigateApiError(
                "request_rejected",
                upstream_status=400,
                upstream_detail="yaml: path not exist",
            )

    def service_started_at(self):
        return 1000.0 + 100 * self.restart_calls

    def restart(self):
        self.operations.append(("restart",))
        self.restart_calls += 1
        self.current_stats = {
            key: value
            for key, value in self.current_stats.items()
            if key in self.current_config["cameras"]
        }


class FrigateTargetTests(unittest.TestCase):
    def test_empty_top_level_mapping_keeps_inline_comment_valid(self) -> None:
        raw_config = (
            "mqtt:\n"
            "  enabled: false\n"
            "cameras:     # No cameras defined, UI wizard should be used\n"
            "  camadmiral_synthetic:\n"
            "    enabled: true\n"
            "version: 0.17-0\n"
        )

        transformed = _empty_top_level_mapping(raw_config, "cameras")

        self.assertIn(
            "cameras: {} # No cameras defined, UI wizard should be used\n",
            transformed,
        )
        self.assertNotIn("camadmiral_synthetic", transformed)
        self.assertEqual(yaml.safe_load(transformed)["cameras"], {})

    def test_control_reads_bypass_stale_frigate_cache(self):
        client = FrigateClient(FrigateTarget('synthetic', 'Synthetic', 'http://frigate.example.test'))
        seen = []
        def response(request, timeout):
            seen.append(request)
            result = io.BytesIO(b'{}')
            result.headers = {}
            return result
        with patch.object(client._opener, 'open', side_effect=response):
            client.config()
            client.runtime_streams()
            client.raw_paths()
        self.assertEqual(3, len(seen))
        self.assertTrue(all(request.get_header('X-cache-bypass') == '1' for request in seen))

    def test_raw_config_save_uses_plain_text_endpoint(self) -> None:
        target = FrigateTarget(
            "frigate-primary",
            "Primary Frigate",
            "http://127.0.0.1:20001",
        )
        client = FrigateClient(target)
        raw_config = "cameras: {}\nversion: 0.17-0\n"
        with patch.object(
            client,
            "_request",
            return_value={"success": True, "message": "Config successfully saved"},
        ) as request:
            client.save_raw_config(raw_config)

        request.assert_called_once_with(
            "POST",
            "/api/config/save?save_option=save",
            raw_body=raw_config.encode("utf-8"),
        )

    def test_restart_required_config_write_does_not_publish_update_topic(self) -> None:
        target = FrigateTarget(
            "frigate-primary",
            "Primary Frigate",
            "http://127.0.0.1:20001",
        )
        client = FrigateClient(target)
        with patch.object(
            client,
            "_request",
            return_value={"success": True, "message": "Config successfully updated"},
        ) as request:
            client.set_config(
                {"cameras": {"camadmiral_synthetic": ""}},
                requires_restart=True,
            )

        request.assert_called_once_with(
            "PUT",
            "/api/config/set",
            {
                "requires_restart": 1,
                "config_data": {"cameras": {"camadmiral_synthetic": ""}},
            },
        )

    def test_restart_uses_supported_frigate_endpoint(self) -> None:
        target = FrigateTarget(
            "frigate-primary",
            "Primary Frigate",
            "http://127.0.0.1:20001",
        )
        client = FrigateClient(target)
        with patch.object(
            client,
            "_request",
            return_value={"success": True, "message": "Restarting"},
        ) as request:
            client.restart()

        request.assert_called_once_with("POST", "/api/restart")

    def test_frigate_017_camera_stats_are_read_from_nested_cameras(self) -> None:
        target = FrigateTarget(
            "frigate-primary",
            "Primary Frigate",
            "http://127.0.0.1:20001",
        )
        client = FrigateClient(target)
        with patch.object(
            client,
            "_request",
            return_value={
                "cameras": {"camadmiral_synthetic": {"camera_fps": 5.0}},
                "service": {"uptime": 60},
            },
        ):
            stats = client.stats()

        self.assertEqual(stats, {"camadmiral_synthetic": {"camera_fps": 5.0}})

    def test_saved_frigate_config_is_parsed_from_raw_yaml(self) -> None:
        target = FrigateTarget(
            "frigate-primary",
            "Primary Frigate",
            "http://127.0.0.1:20001",
        )
        client = FrigateClient(target)
        with patch.object(
            client,
            "_request",
            return_value=(
                "cameras:\n"
                "  camadmiral_saved:\n"
                "    enabled: false\n"
                "go2rtc:\n"
                "  streams:\n"
                "    camadmiral_saved_record:\n"
                "      - rtsp://camera.invalid/main\n"
            ),
        ):
            config = client.raw_config()

        self.assertIn("camadmiral_saved", config["cameras"])
        self.assertIn("camadmiral_saved_record", config["go2rtc"]["streams"])

    def test_recording_metadata_query_encodes_camera_and_supplies_current_time_bounds(self):
        client = FrigateClient(FrigateTarget('synthetic', 'Synthetic', 'http://frigate.example.test'))
        rows = [{'start_time': 1000, 'end_time': 1003, 'segment_size': 1}]
        with patch.object(client, '_request', return_value=rows) as request, \
             patch('camadmiral.frigate.time.time', return_value=1010):
            self.assertEqual(rows, client.recordings_since('camera/with space', 1000))
        request.assert_called_once_with('GET', '/api/camera%2Fwith%20space/recordings?after=1000&before=1010')

    def test_recording_metadata_rejects_non_list_and_non_object_rows(self):
        client = FrigateClient(FrigateTarget('synthetic', 'Synthetic', 'http://frigate.example.test'))
        for value in ({}, [None], ['invalid']):
            with patch.object(client, '_request', return_value=value):
                with self.assertRaises(FrigateApiError):
                    client.recordings_since('synthetic', 1000)

    def test_service_start_identity_is_validated_for_restart_confirmation(self):
        client = FrigateClient(FrigateTarget("synthetic", "Synthetic", "http://frigate.example.test"))
        with patch.object(client, "_request", return_value={"service": {"last_updated": 1000.5, "uptime": 50}}):
            self.assertEqual(950.5, client.service_started_at())
        for value in ({}, {"service": {"last_updated": "nan", "uptime": 0}}, {"service": {"last_updated": 1000, "uptime": -1}}):
            with patch.object(client, "_request", return_value=value):
                with self.assertRaises(FrigateApiError):
                    client.service_started_at()

    def test_runtime_pause_waits_for_capture_stop_and_ignores_unrelated_messages(self):
        client = FrigateClient(FrigateTarget("synthetic", "Synthetic", "https://frigate.example.test/proxy"))
        connection = Mock()
        connection.recv.side_effect = [json.dumps(m) for m in (
            {"topic": "other/status/detect", "payload": "disabled"},
            {"topic": "synthetic_camera/enabled/state", "payload": "OFF"},
            {"topic": "synthetic_camera/status/detect", "payload": "disabled"},
            {"topic": "synthetic_camera/status/record", "payload": "disabled"},
        )]
        with patch("camadmiral.frigate.websocket_connect") as connect:
            connect.return_value.__enter__.return_value = connection
            client.set_runtime_camera_enabled("synthetic_camera", False)
        self.assertEqual("wss://frigate.example.test/proxy/ws", connect.call_args.args[0])
        self.assertIsNone(connect.call_args.kwargs["proxy"])
        self.assertEqual({"topic": "synthetic_camera/enabled/set", "payload": "OFF"}, json.loads(connection.send.call_args.args[0]))
        self.assertEqual(4, connection.recv.call_count)

    def test_runtime_resume_requires_online_capture_after_enable_ack(self):
        client = FrigateClient(FrigateTarget("synthetic", "Synthetic", "http://frigate.example.test"))
        connection = Mock()
        connection.recv.side_effect = [json.dumps(m) for m in (
            {"topic": "synthetic_camera/enabled/state", "payload": "ON"},
            {"topic": "synthetic_camera/status/detect", "payload": "online"},
        )]
        with patch("camadmiral.frigate.websocket_connect") as connect:
            connect.return_value.__enter__.return_value = connection
            client.set_runtime_camera_enabled("synthetic_camera", True)
        self.assertEqual(2, connection.recv.call_count)
        self.assertEqual("ws://frigate.example.test/ws", connect.call_args.args[0])

    def test_runtime_timeout_reports_only_missing_acknowledgement_stages(self):
        import contextlib
        client = FrigateClient(FrigateTarget("synthetic", "Synthetic", "http://frigate.example.test"))
        connection = Mock()
        connection.recv.side_effect = [json.dumps({"topic": "secret/enabled/state", "payload": "OFF"}), TimeoutError("rtsp://user:password@camera/stream")]
        output = io.StringIO()
        with patch("camadmiral.frigate.websocket_connect") as connect, contextlib.redirect_stdout(output):
            connect.return_value.__enter__.return_value = connection
            with self.assertRaises(FrigateApiError):
                client.set_runtime_camera_enabled("secret", False)
        diagnostic = json.loads(output.getvalue().split(": ", 1)[1])
        self.assertEqual(["status/detect", "status/record"], diagnostic["missing"])
        self.assertEqual("TimeoutError", diagnostic["error_type"])
        self.assertNotIn("secret", output.getvalue())
        self.assertNotIn("password", output.getvalue())

    def test_runtime_control_rejects_missing_ack_and_invalid_messages(self):
        client = FrigateClient(FrigateTarget("synthetic", "Synthetic", "http://frigate.example.test"))
        for response, code in ((TimeoutError(), "target_unavailable"), ("not-json", "invalid_response"), ("[]", "invalid_response")):
            with self.subTest(code=code, response=type(response).__name__):
                connection = Mock()
                if isinstance(response, Exception):
                    connection.recv.side_effect = response
                else:
                    connection.recv.return_value = response
                with patch("camadmiral.frigate.websocket_connect") as connect:
                    connect.return_value.__enter__.return_value = connection
                    with self.assertRaises(FrigateApiError) as raised:
                        client.set_runtime_camera_enabled("synthetic_camera", False)
                self.assertEqual(code, raised.exception.code)

    def test_http_error_detail_is_bounded_and_redacts_url_credentials(self) -> None:
        target = FrigateTarget(
            "frigate-primary",
            "Primary Frigate",
            "http://127.0.0.1:20001",
        )
        client = FrigateClient(target)
        response = json.dumps(
            {
                "message": (
                    "Failed rtsp://operator:synthetic-secret@192.0.2.20/live: "
                    "yaml: path not exist"
                )
            }
        ).encode("utf-8")
        error = urllib.error.HTTPError(
            "http://127.0.0.1:20001/api/go2rtc/streams/test",
            400,
            "Bad Request",
            {},
            io.BytesIO(response),
        )

        with patch.object(client._opener, "open", side_effect=error):
            with self.assertRaises(FrigateApiError) as raised:
                client.runtime_streams()

        self.assertEqual(raised.exception.upstream_status, 400)
        self.assertIn("rtsp://***@192.0.2.20/live", raised.exception.upstream_detail)
        self.assertNotIn("synthetic-secret", raised.exception.upstream_detail)

    def test_frigate_client_does_not_follow_redirects(self) -> None:
        target = FrigateTarget(
            "frigate-remote",
            "Remote Frigate",
            "https://frigate.example.test/proxy",
        )
        client = FrigateClient(target)
        handler = next(
            item
            for item in client._opener.handlers
            if item.__class__.__name__ == "_NoRedirectHandler"
        )

        self.assertIsNone(
            handler.redirect_request(
                Mock(),
                Mock(),
                302,
                "Found",
                {},
                "https://redirect.example.test/",
            )
        )

    def test_all_configured_targets_are_loaded(self) -> None:
        repository = Mock()
        repository.frigate_targets.return_value = [
            {
                "target_id": "frigate-primary",
                "name": "Primary Frigate",
                "api_url": "http://127.0.0.1:20001",
            }
        ]
        targets = load_frigate_targets(repository)

        self.assertEqual([target.target_id for target in targets], ["frigate-primary"])
        self.assertEqual(targets[0].api_url, "http://127.0.0.1:20001")
        repository.frigate_targets.assert_called_once_with()

    def test_frigate_url_accepts_operator_selected_http_endpoints(self) -> None:
        self.assertEqual(
            normalize_frigate_api_url("http://127.0.0.1:20001/"),
            "http://127.0.0.1:20001",
        )
        self.assertEqual(
            normalize_frigate_api_url("http://192.0.2.10:5000"),
            "http://192.0.2.10:5000",
        )
        self.assertEqual(
            normalize_frigate_api_url("https://frigate.example.test/proxy/"),
            "https://frigate.example.test/proxy",
        )
        self.assertEqual(
            normalize_frigate_api_url("http://[2001:db8::10]:5000/"),
            "http://[2001:db8::10]:5000",
        )

    def test_frigate_url_rejects_unsupported_or_secret_bearing_urls(self) -> None:
        for value in (
            "ftp://frigate.example.test/config",
            "http://user:secret@frigate.example.test:5000",
            "http://frigate.example.test:5000?target=other",
            "http://frigate.example.test:5000/#section",
            "http://frigate.example.test:70000",
        ):
            with self.subTest(value=value):
                with self.assertRaises(FrigateApiError) as raised:
                    normalize_frigate_api_url(value)
                self.assertEqual(raised.exception.code, "invalid_target_url")

    def test_media_host_comes_from_private_scanner_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inventory.json"
            path.write_text(
                json.dumps({"network": {"address": "192.168.50.12"}}),
                encoding="utf-8",
            )
            self.assertEqual(media_host_from_inventory(path), "192.168.50.12")

    def test_lan_mode_uses_current_interface_instead_of_stale_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inventory.json"
            path.write_text(
                json.dumps({"network": {"address": "192.168.50.12"}}),
                encoding="utf-8",
            )
            interface = Mock(address="192.168.50.44")
            with patch("camadmiral.frigate.default_lan_interface", return_value=interface):
                self.assertEqual(media_host_for_mode(path, "lan"), "192.168.50.44")

    def test_localhost_mode_uses_hostname_literal(self) -> None:
        self.assertEqual(media_host_for_mode(Path("unused"), "localhost"), "localhost")


class FrigateReconciliationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.repository = CameraRepository(
            Path(self.temporary.name) / "camadmiral.db",
            b"k" * 32,
        )
        self.repository.migrate()
        adoption = self.repository.adopt(
            {"candidate_uuid": "candidate-1", "display_name": "Entrance"},
            "operator",
            "upstream-secret",
            [
                {
                    "token": "main",
                    "name": "Main",
                    "uri": "rtsp://192.0.2.20/main",
                    "width": 1920,
                    "height": 1080,
                    "encoding": "H264",
                    "fps": 20,
                    "bitrate_kbps": 2048,
                },
                {
                    "token": "sub",
                    "name": "Sub",
                    "uri": "rtsp://192.0.2.20/sub",
                    "width": 640,
                    "height": 360,
                    "encoding": "H264",
                    "fps": 10,
                    "bitrate_kbps": 256,
                },
            ],
            {"record": "main", "detect": "sub"},
        )
        by_token = {stream["profile_token"]: stream for stream in adoption["streams"]}
        self.repository.record_probe_results(
            {
                by_token["main"]["stream_uuid"]: ProbeResult(
                    "ready", 20, "h264", "aac", 1920, 1080, 20
                ),
                by_token["sub"]["stream_uuid"]: ProbeResult(
                    "ready", 20, "h264", None, 640, 360, 10
                ),
            }
        )
        self.camera_uuid = adoption["camera_uuid"]
        self.target = FrigateTarget(
            "frigate-primary",
            "Primary Frigate",
            "http://127.0.0.1:20001",
        )
        self.repository.save_frigate_target(
            self.target.target_id,
            self.target.name,
            self.target.api_url,
            audio_mode="preserve",
        )
        self.repository.select_frigate_camera(self.target.target_id, self.camera_uuid)
        self.client = FakeFrigateClient(self.target)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_full_sync_persists_017_removal_without_hot_removing_camera(self) -> None:
        stale_camera = "camadmiral_stale_camera"
        stale_streams = {f"{stale_camera}_record", f"{stale_camera}_detect"}
        self.client.current_config["cameras"].update(
            {
                stale_camera: {"enabled": True},
                "operator_camera": {"enabled": True},
                "operator_camera_two": {"enabled": False},
            }
        )
        self.client.current_raw_paths["cameras"].update(
            {
                stale_camera: {"ffmpeg": {"inputs": []}},
                "operator_camera": {"ffmpeg": {"inputs": []}},
                "operator_camera_two": {"ffmpeg": {"inputs": []}},
            }
        )
        self.client.current_raw_paths["go2rtc"]["streams"].update(
            {
                **{name: ["rtsp://stale.invalid/stream"] for name in stale_streams},
                "operator_stream": ["rtsp://camera.invalid/stream"],
            }
        )
        self.client.current_runtime.update({name: {} for name in stale_streams})

        preview = full_sync_preview(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        result = full_sync_frigate(
            self.repository,
            self.target,
            media_host="192.168.50.12",
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(preview["stale_cameras"], [stale_camera])
        self.assertEqual(set(preview["stale_streams"]), stale_streams)
        self.assertEqual(result["removed_cameras"], 1)
        self.assertEqual(result["removed_streams"], 2)
        self.assertTrue(result["restart_recommended"])
        self.assertIn("operator_camera", self.client.current_config["cameras"])
        self.assertIn("operator_stream", self.client.current_raw_paths["go2rtc"]["streams"])
        self.assertIn(stale_camera, self.client.current_config["cameras"])
        self.assertFalse(self.client.raw_config()["cameras"][stale_camera]["record"]["enabled"])
        self.assertTrue(stale_streams.isdisjoint(self.client.current_raw_paths["go2rtc"]["streams"]))
        self.assertTrue(stale_streams.issubset(self.client.current_runtime))
        self.assertEqual(self.client.runtime_deletes, [])
        self.assertIn(
            ({"cameras": {stale_camera: {"record": {"enabled": False}}}}, f"config/cameras/{stale_camera}/record"),
            self.client.config_writes,
        )
        self.assertIn(
            ({"go2rtc": {"streams": {name: "" for name in stale_streams}}}, None),
            self.client.config_writes,
        )
        self.assertFalse(self.client.raw_config()["cameras"][stale_camera]["ui"]["dashboard"])
        self.assertIn(
            {"go2rtc": {"streams": {name: "" for name in stale_streams}}},
            self.client.restart_config_writes,
        )
        self.assertEqual(self.client.restart_calls, 0)

    def test_full_sync_retains_disabled_entries_when_all_cameras_are_stale(self) -> None:
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        first_key = frigate_camera_key(self.camera_uuid)
        second_key = "camadmiral_second_stale"
        self.client.current_raw_paths["cameras"][second_key] = {
            "ffmpeg": {"inputs": []}
        }
        self.client.current_raw_config["cameras"][second_key] = {"enabled": True}
        self.repository.deselect_frigate_camera(self.target.target_id, self.camera_uuid)
        self.client.operations.clear()

        result = full_sync_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(result["removed_cameras"], 2)
        self.assertEqual(self.client.raw_config_saves, [])
        for key in (first_key, second_key):
            saved = self.client.raw_config()["cameras"][key]
            self.assertFalse(saved["enabled"])
            self.assertFalse(saved["record"]["enabled"])
            self.assertFalse(saved["ui"]["dashboard"])

    def test_full_sync_recommends_restart_without_interrupting_frigate(self) -> None:
        stale_camera = "camadmiral_stale_worker"
        stale_streams = {f"{stale_camera}_record", f"{stale_camera}_detect"}
        self.client.current_config["cameras"][stale_camera] = {"enabled": True}
        self.client.current_raw_paths["cameras"][stale_camera] = {
            "ffmpeg": {"inputs": []}
        }
        self.client.current_raw_paths["go2rtc"]["streams"].update(
            {name: ["rtsp://stale.invalid/stream"] for name in stale_streams}
        )
        self.client.current_runtime.update({name: {} for name in stale_streams})
        self.client.current_stats[stale_camera] = {"camera_fps": 0.0}
        self.client.retain_removed_camera_stats = True

        with patch("camadmiral.frigate.CAMERA_DYNAMIC_CLEANUP_GRACE_SECONDS", 0):
            result = full_sync_frigate(
                self.repository,
                self.target,
                media_host="192.168.50.12",
                client_factory=lambda _target: self.client,
            )

        self.assertEqual(result["removed_cameras"], 1)
        self.assertTrue(result["restart_recommended"])
        self.assertEqual(self.client.restart_calls, 0)
        self.assertIn(stale_camera, self.client.current_stats)
        self.assertNotIn(("restart",), self.client.operations)

    def test_full_sync_keeps_restart_warning_for_orphaned_worker(self) -> None:
        orphaned_camera = "camadmiral_orphaned_worker"
        orphaned_streams = {
            f"{orphaned_camera}_record",
            f"{orphaned_camera}_detect",
        }
        self.client.current_runtime.update({name: {} for name in orphaned_streams})
        self.client.current_stats[orphaned_camera] = {"camera_fps": 0.0}
        self.client.retain_removed_camera_stats = True

        with patch("camadmiral.frigate.CAMERA_DYNAMIC_CLEANUP_GRACE_SECONDS", 0):
            result = full_sync_frigate(
                self.repository,
                self.target,
                media_host="192.168.50.12",
                client_factory=lambda _target: self.client,
            )

        self.assertEqual(result["removed_cameras"], 0)
        self.assertEqual(result["removed_streams"], 2)
        self.assertTrue(result["restart_recommended"])
        self.assertEqual(self.client.restart_calls, 0)
        self.assertIn(orphaned_camera, self.client.current_stats)

    def test_full_sync_tolerates_configured_stream_missing_from_runtime(self) -> None:
        stale_camera = "camadmiral_partial_drift"
        stale_record = f"{stale_camera}_record"
        stale_detect = f"{stale_camera}_detect"
        self.client.current_raw_paths["go2rtc"]["streams"].update(
            {
                stale_record: ["rtsp://stale.invalid/main"],
                stale_detect: ["rtsp://stale.invalid/sub"],
            }
        )
        self.client.current_runtime[stale_record] = {"producers": []}

        result = full_sync_frigate(
            self.repository,
            self.target,
            media_host="192.168.50.12",
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(result["removed_streams"], 2)
        self.assertEqual(self.client.runtime_deletes, [stale_record])
        self.assertNotIn(stale_record, self.client.current_raw_paths["go2rtc"]["streams"])
        self.assertNotIn(stale_detect, self.client.current_raw_paths["go2rtc"]["streams"])

    def test_full_sync_accepts_rejected_delete_when_live_stream_is_gone(self) -> None:
        stale_stream = "camadmiral_ambiguous_delete_detect"
        self.client.current_raw_paths["go2rtc"]["streams"][stale_stream] = [
            "rtsp://stale.invalid/sub"
        ]
        self.client.current_runtime[stale_stream] = {"producers": []}
        self.client.runtime_delete_failures[stale_stream] = "after"

        result = full_sync_frigate(
            self.repository,
            self.target,
            media_host="192.168.50.12",
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(result["removed_streams"], 1)
        self.assertNotIn(stale_stream, self.client.current_runtime)
        self.assertNotIn(stale_stream, self.client.current_raw_paths["go2rtc"]["streams"])

    def test_full_sync_waits_for_frigate_runtime_cleanup_propagation(self) -> None:
        stale_stream = "camadmiral_delayed_cleanup_detect"
        self.client.current_raw_paths["go2rtc"]["streams"][stale_stream] = [
            "rtsp://stale.invalid/sub"
        ]
        self.client.current_runtime[stale_stream] = {"producers": []}
        runtime_streams = self.client.runtime_streams
        delayed_reads = 0

        def delayed_runtime_streams():
            nonlocal delayed_reads
            current = runtime_streams()
            if self.client.runtime_deletes and delayed_reads < 2:
                delayed_reads += 1
                return {**current, stale_stream: {"producers": []}}
            return current

        self.client.runtime_streams = delayed_runtime_streams
        with patch("camadmiral.frigate.time.sleep") as sleep:
            result = full_sync_frigate(
                self.repository,
                self.target,
                media_host="192.168.50.12",
                client_factory=lambda _target: self.client,
            )

        self.assertEqual(result["removed_streams"], 1)
        self.assertEqual(delayed_reads, 2)
        self.assertEqual(sleep.call_count, 2)

    def test_full_sync_removes_runtime_only_stale_stream(self) -> None:
        stale_stream = "camadmiral_runtime_only_detect"
        self.client.current_runtime[stale_stream] = {"producers": []}
        self.client.runtime_delete_failures[stale_stream] = "after"

        preview = full_sync_preview(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        result = full_sync_frigate(
            self.repository,
            self.target,
            media_host="192.168.50.12",
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(preview["stale_streams"], [stale_stream])
        self.assertEqual(result["removed_streams"], 1)
        self.assertNotIn(stale_stream, self.client.current_runtime)
        self.assertFalse(
            any(
                config.get("go2rtc", {}).get("streams", {}).get(stale_stream) == ""
                for config, _topic in self.client.config_writes
            )
        )

    def test_full_sync_rejects_failed_delete_when_live_stream_remains(self) -> None:
        stale_stream = "camadmiral_rejected_delete_detect"
        self.client.current_raw_paths["go2rtc"]["streams"][stale_stream] = [
            "rtsp://stale.invalid/sub"
        ]
        self.client.current_runtime[stale_stream] = {"producers": []}
        self.client.runtime_delete_failures[stale_stream] = "before"

        with (
            patch("camadmiral.frigate.RUNTIME_CLEANUP_TIMEOUT_SECONDS", 0),
            self.assertRaises(FrigateApiError) as raised,
        ):
            full_sync_frigate(
                self.repository,
                self.target,
                media_host="192.168.50.12",
                client_factory=lambda _target: self.client,
            )

        self.assertEqual(raised.exception.code, "request_rejected")
        self.assertEqual(raised.exception.stage, "remove_runtime_stream")
        self.assertEqual(raised.exception.resource, stale_stream)
        self.assertIn(stale_stream, self.client.current_runtime)
        self.assertNotIn(stale_stream, self.client.current_raw_paths["go2rtc"]["streams"])

        self.client.runtime_delete_failures.pop(stale_stream)
        retry = full_sync_frigate(
            self.repository,
            self.target,
            media_host="192.168.50.12",
            client_factory=lambda _target: self.client,
        )
        self.assertEqual(retry["removed_streams"], 1)
        self.assertNotIn(stale_stream, self.client.current_runtime)

    def test_full_sync_preview_uses_saved_config_instead_of_live_view(self) -> None:
        stale_camera = "camadmiral_saved_only"
        stale_stream = f"{stale_camera}_record"
        self.client.raw_config = lambda: {
            "cameras": {stale_camera: {"enabled": False}},
            "go2rtc": {"streams": {stale_stream: ["rtsp://stale.invalid/main"]}},
        }
        self.client.raw_paths = lambda: {"cameras": {}, "go2rtc": {"streams": {}}}

        preview = full_sync_preview(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(preview["stale_cameras"], [stale_camera])
        self.assertEqual(preview["stale_streams"], [stale_stream])

    def test_desired_camera_uses_full_stable_id_and_one_shared_password(self) -> None:
        camera = self.repository.consumer_inventory()[0]
        desired = desired_camera(camera, "shared-media-secret", "192.168.50.12")

        self.assertEqual(desired["key"], frigate_camera_key(self.camera_uuid))
        self.assertTrue(desired["key"].startswith("camadmiral_"))
        self.assertEqual(len(desired["streams"]), 2)
        for sources in desired["streams"].values():
            self.assertIn("camadmiral:shared-media-secret@192.168.50.12:18554", sources[0])
            self.assertNotIn("upstream-secret", sources[0])
        self.assertEqual(desired["camera_config"]["detect"], {"width": 640, "height": 360})

    def test_config_preview_masks_password_but_keeps_plaintext_for_copy(self) -> None:
        preview = frigate_camera_configuration(
            self.repository,
            self.target,
            self.camera_uuid,
            media_host="192.168.50.12",
        )

        password = self.repository.rtsp_access_password()
        self.assertIn(password, preview["configuration"])
        self.assertNotIn(password, preview["display_configuration"])
        self.assertIn("********", preview["display_configuration"])

    def test_unselected_camera_is_not_reconciled(self) -> None:
        self.repository.deselect_frigate_camera(self.target.target_id, self.camera_uuid)

        result = reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(result, {"applied": 0, "pending": 0})
        self.assertEqual(self.client.capability_checks, 0)
        self.assertEqual(self.client.config_writes, [])

    def test_remove_selected_camera_persists_017_cleanup_and_requires_restart(self) -> None:
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        self.client.current_config["cameras"]["operator_camera"] = {"enabled": True}
        self.client.current_raw_paths["cameras"]["operator_camera"] = {
            "ffmpeg": {"inputs": []}
        }
        self.client.current_raw_paths["go2rtc"]["streams"]["operator_stream"] = [
            "rtsp://camera.invalid/main"
        ]

        result = remove_frigate_camera(
            self.repository,
            self.target,
            self.camera_uuid,
            client_factory=lambda _target: self.client,
        )

        key = frigate_camera_key(self.camera_uuid)
        self.assertEqual(
            result,
            {
                "removed_cameras": 1,
                "removed_streams": 2,
                "restart_recommended": True,
            },
        )
        self.assertIn(key, self.client.current_config["cameras"])
        self.assertFalse(self.client.raw_config()["cameras"][key]["enabled"])
        self.assertIn("operator_camera", self.client.current_config["cameras"])
        self.assertIn("operator_stream", self.client.current_raw_paths["go2rtc"]["streams"])
        self.assertEqual(self.client.runtime_deletes, [])
        self.assertFalse(self.client.raw_config()["cameras"][key]["record"]["enabled"])
        self.assertEqual(
            self.repository.selected_frigate_camera_uuids(self.target.target_id), []
        )
        self.assertIsNone(
            self.repository.frigate_binding(self.target.target_id, self.camera_uuid)
        )

    def test_retirement_survives_full_sync_and_reselection_restores_recording(self) -> None:
        reconcile_frigate(self.repository, self.target, client_factory=lambda _: self.client)
        key = frigate_camera_key(self.camera_uuid)
        self.client.set_config({"cameras": {key: {"record": {"enabled": True}}}})
        remove_frigate_camera(self.repository, self.target, self.camera_uuid,
                              client_factory=lambda _: self.client)
        saved = self.client.raw_config()["cameras"][key]
        self.assertFalse(saved["enabled"])
        self.assertFalse(saved["record"]["enabled"])
        self.assertFalse(saved["ui"]["dashboard"])
        self.assertEqual(full_sync_preview(self.repository, self.target,
                         client_factory=lambda _: self.client)["stale_cameras"], [])
        full_sync_frigate(self.repository, self.target, client_factory=lambda _: self.client)
        self.assertIn(key, self.client.raw_config()["cameras"])
        self.repository.select_frigate_camera(self.target.target_id, self.camera_uuid)
        with patch("camadmiral.frigate.FRIGATE_RESTART_SETTLE_SECONDS", 0):
            result = reconcile_frigate(self.repository, self.target,
                                       client_factory=lambda _: self.client,
                                       allow_restart=True)
        self.assertEqual(result["pending"], 0)
        restored = self.client.raw_config()["cameras"][key]
        self.assertTrue(restored["enabled"])
        self.assertTrue(restored["record"]["enabled"])
        self.assertNotIn("dashboard", restored.get("ui", {}))
        self.assertEqual(self.repository.retired_frigate_cameras(self.target.target_id), {})

    def test_retirement_retry_preserves_original_settings_after_partial_failure(self) -> None:
        reconcile_frigate(self.repository, self.target, client_factory=lambda _: self.client)
        key = frigate_camera_key(self.camera_uuid)
        self.client.set_config({"cameras": {key: {"record": {"enabled": True}}}})
        write = self.client.set_config

        def fail_disable(config_data, **kwargs):
            if kwargs.get("update_topic") == f"config/cameras/{key}/enabled":
                raise FrigateApiError("request_rejected")
            return write(config_data, **kwargs)

        with patch.object(self.client, "set_config", side_effect=fail_disable):
            with self.assertRaises(FrigateApiError):
                remove_frigate_camera(self.repository, self.target, self.camera_uuid,
                                      client_factory=lambda _: self.client)
        self.assertIn(self.camera_uuid,
                      self.repository.selected_frigate_camera_uuids(self.target.target_id))
        remove_frigate_camera(self.repository, self.target, self.camera_uuid,
                              client_factory=lambda _: self.client)
        restore = self.repository.retired_frigate_cameras(self.target.target_id)[key]
        self.assertTrue(restore["record"]["enabled"])
        self.assertEqual(restore["ui"]["dashboard"], "")

    def test_remove_selected_camera_never_restarts_for_stale_worker(self) -> None:
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        key = frigate_camera_key(self.camera_uuid)
        self.client.retain_removed_camera_stats = True

        with patch("camadmiral.frigate.CAMERA_DYNAMIC_CLEANUP_GRACE_SECONDS", 0):
            result = remove_frigate_camera(
                self.repository,
                self.target,
                self.camera_uuid,
                client_factory=lambda _target: self.client,
            )

        self.assertTrue(result["restart_recommended"])
        self.assertEqual(self.client.restart_calls, 0)
        self.assertIn(key, self.client.current_stats)
        self.assertIn(key, self.client.current_config["cameras"])
        self.assertFalse(self.client.raw_config()["cameras"][key]["enabled"])
        self.assertNotIn(("restart",), self.client.operations)

    def test_remove_selected_camera_requires_restart_on_newer_frigate_too(self) -> None:
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        self.client.current_config["version"] = "0.18.0"

        result = remove_frigate_camera(
            self.repository,
            self.target,
            self.camera_uuid,
            client_factory=lambda _target: self.client,
        )

        key = frigate_camera_key(self.camera_uuid)
        self.assertTrue(result["restart_recommended"])
        self.assertIn(key, self.client.current_config["cameras"])
        self.assertFalse(self.client.raw_config()["cameras"][key]["enabled"])
        self.assertFalse(self.client.raw_config()["cameras"][key]["ui"]["dashboard"])

    def test_restart_required_clears_after_removed_runtime_resources_stop(self) -> None:
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        key = frigate_camera_key(self.camera_uuid)
        self.repository.deselect_frigate_camera(self.target.target_id, self.camera_uuid)

        self.assertTrue(
            frigate_restart_required(
                self.repository,
                self.target,
                client_factory=lambda _target: self.client,
            )
        )

        self.client.current_stats.pop(key)
        self.client.current_runtime.pop(f"{key}_record")
        self.client.current_runtime.pop(f"{key}_detect")

        self.assertTrue(
            frigate_restart_required(
                self.repository,
                self.target,
                client_factory=lambda _target: self.client,
            )
        )

        self.client.current_config["cameras"].pop(key)

        self.assertFalse(
            frigate_restart_required(
                self.repository,
                self.target,
                client_factory=lambda _target: self.client,
            )
        )

    def test_idle_role_stream_remains_valid_frigate_configuration(self) -> None:
        camera = self.repository.consumer_inventory()[0]
        record = next(stream for stream in camera["streams"] if "record" in stream["roles"])
        record["health_status"] = "unknown"
        record["probe_status"] = "idle"

        desired = desired_camera(camera, "shared-media-secret", "192.168.50.12")

        self.assertIsNotNone(desired)
        self.assertEqual(len(desired["camera_config"]["ffmpeg"]["inputs"]), 2)

    def test_live_quality_migrates_legacy_roles(self):
        def sync():
            result = reconcile_frigate(self.repository, self.target, client_factory=lambda _: self.client,
                                       verification_timeout=0)
            self.assertEqual(result, {"applied": 1, "pending": 0})

        sync()
        key = next(iter(self.client.current_config["cameras"]))
        before = self.client.raw_config()
        for cfg in (self.client.current_config, self.client.current_raw_config):
            cfg["cameras"][key]["live"]["streams"] = {"Record": key + "_record", "Detect": key + "_detect"}
        self.client.operations.clear()
        sync()
        expected = [("Low Resolution", key + "_detect"), ("High Resolution", key + "_record")]
        self.assertEqual(list(self.client.config()["cameras"][key]["live"]["streams"].items()), expected)
        self.assertEqual(before, self.client.raw_config())
        self.assertEqual(self.client.restart_calls, 0)
        self.client.operations.clear()
        sync()
        self.assertEqual(self.client.operations, [])

    def test_reconcile_persists_and_hot_adds_then_becomes_idempotent(self) -> None:
        factory = lambda _target: self.client

        first = reconcile_frigate(self.repository, self.target, client_factory=factory)
        writes_after_first = (len(self.client.config_writes), len(self.client.runtime_writes))
        second = reconcile_frigate(self.repository, self.target, client_factory=factory)

        self.assertEqual(first, {"applied": 1, "pending": 0})
        self.assertEqual(second, {"applied": 1, "pending": 0})
        self.assertEqual(writes_after_first, (2, 2))
        self.assertEqual(
            (len(self.client.config_writes), len(self.client.runtime_writes)),
            writes_after_first,
        )

    def test_verification_reports_specific_configuration_mismatches(self) -> None:
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        camera = self.repository.consumer_inventory()[0]
        desired = desired_camera(
            camera,
            self.repository.rtsp_access_password(),
            "127.0.0.1",
        )
        assert desired is not None

        fixtures = {
            "camera_configuration_missing": lambda state: state[0]["cameras"].pop(
                desired["key"]
            ),
            "camera_name_mismatch": lambda state: state[0]["cameras"][desired["key"]].__setitem__(
                "friendly_name", "Different name"
            ),
            "detect_settings_mismatch": lambda state: state[0]["cameras"][desired["key"]][
                "detect"
            ].__setitem__("width", 1),
            "live_streams_mismatch": lambda state: state[0]["cameras"][desired["key"]][
                "live"
            ].__setitem__("streams", {}),
            "ffmpeg_inputs_mismatch": lambda state: state[1]["cameras"][desired["key"]][
                "ffmpeg"
            ].__setitem__("inputs", []),
            "saved_stream_mismatch": lambda state: state[1]["go2rtc"]["streams"].pop(
                next(iter(desired["streams"]))
            ),
            "runtime_stream_missing": lambda state: state[3].pop(
                next(iter(desired["streams"]))
            ),
        }
        base_state = (
            self.client.config(),
            self.client.raw_paths(),
            self.client.raw_config(),
            self.client.runtime_streams(),
        )
        for expected, mutate in fixtures.items():
            with self.subTest(expected=expected):
                state = copy.deepcopy(base_state)
                mutate(state)
                self.assertEqual(_actual_mismatch(desired, *state), expected)

    def test_verification_retries_read_only_until_camera_process_appears(self) -> None:
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        camera = self.repository.consumer_inventory()[0]
        desired = desired_camera(
            camera,
            self.repository.rtsp_access_password(),
            "127.0.0.1",
        )
        assert desired is not None
        expected_stats = self.client.current_stats
        calls = {"stats": 0}

        def delayed_stats():
            calls["stats"] += 1
            return {} if calls["stats"] < 3 else expected_stats

        self.client.stats = delayed_stats
        writes_before = (len(self.client.config_writes), len(self.client.runtime_writes))

        _wait_for_camera_state(self.client, desired, timeout=1, poll_interval=0)

        self.assertEqual(calls["stats"], 3)
        self.assertEqual(
            (len(self.client.config_writes), len(self.client.runtime_writes)),
            writes_before,
        )

    def test_reconcile_retries_verification_without_repeating_writes(self) -> None:
        original_stats = self.client.stats
        verification_reads = {"count": 0}

        def delayed_stats():
            if not self.client.config_writes:
                return original_stats()
            verification_reads["count"] += 1
            if verification_reads["count"] < 3:
                return {}
            return original_stats()

        self.client.stats = delayed_stats

        result = reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
            verification_timeout=1,
            verification_poll_interval=0,
        )

        key = frigate_camera_key(self.camera_uuid)
        add_topics = [
            topic
            for _data, topic in self.client.config_writes
            if topic and topic.endswith("/add")
        ]
        self.assertEqual(result, {"applied": 1, "pending": 0})
        self.assertEqual(verification_reads["count"], 3)
        self.assertEqual(add_topics, [f"config/cameras/{key}/add"])
        self.assertEqual(len(self.client.config_writes), 2)
        self.assertEqual(len(self.client.runtime_writes), 2)

    def test_verification_timeout_keeps_the_specific_failure(self) -> None:
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        camera = self.repository.consumer_inventory()[0]
        desired = desired_camera(
            camera,
            self.repository.rtsp_access_password(),
            "127.0.0.1",
        )
        assert desired is not None
        self.client.current_runtime.pop(next(iter(desired["streams"])))

        with self.assertRaisesRegex(FrigateApiError, "runtime_stream_missing"):
            _wait_for_camera_state(self.client, desired, timeout=0, poll_interval=0)

    def test_reconcile_uses_saved_address_mode_for_target(self) -> None:
        self.repository.set_frigate_target_address_mode(
            self.target.target_id, "localhost"
        )

        reconcile_frigate(
            self.repository,
            self.target,
            media_host_resolver=lambda mode: {"lan": "192.168.50.44", "localhost": "localhost"}[mode],
            client_factory=lambda _target: self.client,
        )

        sources = [source for _name, source in self.client.runtime_writes]
        self.assertTrue(sources)
        self.assertTrue(all("@localhost:18554/" in source for source in sources))

    def test_lan_address_change_rewrites_managed_streams(self) -> None:
        factory = lambda _target: self.client
        current_host = {"value": "192.168.50.12"}
        resolver = lambda _mode: current_host["value"]

        reconcile_frigate(
            self.repository,
            self.target,
            media_host_resolver=resolver,
            client_factory=factory,
        )
        writes_before_change = len(self.client.runtime_writes)
        current_host["value"] = "192.168.50.44"

        reconcile_frigate(
            self.repository,
            self.target,
            media_host_resolver=resolver,
            client_factory=factory,
        )

        changed = self.client.runtime_writes[writes_before_change:]
        self.assertEqual(len(changed), 2)
        self.assertTrue(all("@192.168.50.44:18554/" in source for _name, source in changed))
        binding = self.repository.frigate_binding(self.target.target_id, self.camera_uuid)
        self.assertEqual(binding["status"], "applied")
        self.assertEqual(binding["applied_hash"], binding["desired_hash"])

    def test_frigate_017_second_camera_does_not_restart_without_permission(self):
        self.client.current_config['cameras']['operator_camera'] = {'enabled': False}
        self.client.drop_add_events = 1
        for _ in range(3):
            result = reconcile_frigate(self.repository, self.target,
                client_factory=lambda _: self.client, verification_timeout=0)
            self.assertEqual({'applied': 0, 'pending': 1}, result)
        self.assertEqual(0, self.client.restart_calls)
        self.assertIn(frigate_camera_key(self.camera_uuid), self.client.raw_config()['cameras'])

    def test_repair_sync_never_restarts_for_second_camera(self):
        self.client.current_config['cameras']['operator_camera'] = {'enabled': False}
        full_sync_frigate(self.repository, self.target,
            client_factory=lambda _: self.client)
        self.assertEqual(0, self.client.restart_calls)

    def test_frigate_017_restarts_for_second_camera_only_with_explicit_permission(self) -> None:
        self.client.current_config["cameras"]["operator_camera"] = {"enabled": False}

        with patch("camadmiral.frigate.time.sleep"):
            result = reconcile_frigate(
                self.repository,
                self.target,
                client_factory=lambda _target: self.client,
                allow_restart=True,
            )

        self.assertEqual(result, {"applied": 1, "pending": 0})
        self.assertEqual(self.client.restart_calls, 1)
        restart_index = self.client.operations.index(("restart",))
        runtime_indexes = [
            index
            for index, operation in enumerate(self.client.operations)
            if operation[0] == "set_runtime_stream"
        ]
        self.assertTrue(runtime_indexes)
        self.assertLess(max(runtime_indexes), restart_index)

    def test_frigate_017_does_not_restart_when_adding_third_configured_camera(self) -> None:
        self.client.current_config["cameras"].update(
            {
                "operator_camera_one": {"enabled": False},
                "operator_camera_two": {"enabled": False},
            }
        )

        result = reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(result, {"applied": 1, "pending": 0})
        self.assertEqual(self.client.restart_calls, 0)

    def test_frigate_018_does_not_restart_when_adding_second_configured_camera(self) -> None:
        self.client.current_config["version"] = "0.18-0"
        self.client.current_config["cameras"]["operator_camera"] = {"enabled": False}

        result = reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(result, {"applied": 1, "pending": 0})
        self.assertEqual(self.client.restart_calls, 0)

    def test_missed_hot_add_waits_without_starting_duplicate_workers(self) -> None:
        self.client.drop_add_events = 1
        factory = lambda _target: self.client

        first = reconcile_frigate(
            self.repository,
            self.target,
            client_factory=factory,
            verification_timeout=0,
        )
        binding = self.repository.frigate_binding(self.target.target_id, self.camera_uuid)
        writes_after_first = (len(self.client.config_writes), len(self.client.runtime_writes))
        second = reconcile_frigate(
            self.repository,
            self.target,
            client_factory=factory,
            verification_timeout=0,
        )

        self.assertEqual(first, {"applied": 0, "pending": 1})
        self.assertEqual(binding["status"], "error")
        self.assertEqual(binding["last_error_code"], "camera_start_pending")
        self.assertEqual(second, {"applied": 0, "pending": 1})
        key = frigate_camera_key(self.camera_uuid)
        add_topics = [topic for _data, topic in self.client.config_writes if topic and topic.endswith("/add")]
        self.assertEqual(add_topics, [f"config/cameras/{key}/add"])
        self.assertEqual(
            (len(self.client.config_writes), len(self.client.runtime_writes)),
            writes_after_first,
        )

        self.client.current_stats[key] = {"camera_fps": 5.0}
        third = reconcile_frigate(self.repository, self.target, client_factory=factory)
        self.assertEqual(third, {"applied": 1, "pending": 0})

    def test_unknown_existing_key_is_not_claimed_or_modified(self) -> None:
        key = frigate_camera_key(self.camera_uuid)
        self.client.current_config["cameras"][key] = {"friendly_name": "Unrelated"}

        result = reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(result, {"applied": 0, "pending": 1})
        self.assertEqual(self.client.config_writes, [])
        self.assertIsNone(self.repository.frigate_binding(self.target.target_id, self.camera_uuid))
        self.assertEqual(self.repository.frigate_camera_selections(self.target.target_id)[0]["sync_error"], "camera_resource_conflict")
        del self.client.current_config["cameras"][key]
        result = reconcile_frigate(self.repository, self.target, client_factory=lambda _: self.client)
        self.assertEqual(result["applied"], 1)
        self.assertIsNone(self.repository.frigate_camera_selections(self.target.target_id)[0]["sync_error"])

    def test_offline_and_auth_failed_streams_sync_saved_configuration(self):
        for health in ("offline", "auth_failed"):
            with self.repository.connect() as connection:
                connection.execute("UPDATE managed_streams SET health_status=?", (health,))
                connection.commit()
            result = reconcile_frigate(self.repository, self.target, client_factory=lambda _: self.client)
            self.assertEqual(result, {"applied": 1, "pending": 0})

    def test_custom_detection_persists_and_default_can_be_restored(self):
        target, camera = self.target.target_id, self.camera_uuid
        self.repository.set_frigate_detection_resolution(target, camera, 800, 450)
        preview = yaml.safe_load(frigate_camera_configuration(self.repository, self.target, camera)["configuration"])
        self.assertEqual(preview["cameras"][frigate_camera_key(camera)]["detect"], {"width": 800, "height": 450})
        self.repository.migrate()
        self.repository.select_frigate_camera(target, camera)
        for _ in range(2):
            reconcile_frigate(self.repository, self.target, client_factory=lambda _: self.client)
            self.assertEqual(self.client.current_config["cameras"][frigate_camera_key(camera)]["detect"], {"width": 800, "height": 450})
        self.repository.set_frigate_detection_resolution(target, camera, None, None)
        reconcile_frigate(self.repository, self.target, client_factory=lambda _: self.client)
        self.assertEqual(self.client.current_config["cameras"][frigate_camera_key(camera)]["detect"], {"width": 640, "height": 360})

    def test_resolution_validation_does_not_write_invalid_values(self):
        for dimensions in [(640, None), (None, 360), (0, 360), (641, 360), (640, 10000)]:
            with self.assertRaises(ValueError):
                self.repository.set_frigate_detection_resolution(self.target.target_id, self.camera_uuid, *dimensions)
        self.assertIsNone(self.repository.frigate_camera_selections(self.target.target_id)[0]["detect_width"])

    def test_upgrade_preserves_existing_selection_and_streams(self):
        before = self.repository.consumer_inventory()
        with self.repository.connect() as connection:
            for field in ('detect_width', 'detect_height', 'sync_error'):
                connection.execute('ALTER TABLE frigate_camera_selections DROP COLUMN ' + field)
            connection.commit()
        self.repository.migrate()
        self.assertEqual(self.repository.consumer_inventory(), before)
        selection = self.repository.frigate_camera_selections(self.target.target_id)[0]
        self.assertEqual(selection['camera_uuid'], self.camera_uuid)
        self.assertIsNone(selection['detect_width'])

    def test_override_is_per_target_not_per_camera(self):
        self.repository.save_frigate_target('other', 'Other', 'http://127.0.0.1:20002')
        self.repository.select_frigate_camera('other', self.camera_uuid)
        self.repository.set_frigate_detection_resolution(self.target.target_id, self.camera_uuid, 800, 450)
        self.assertIsNone(self.repository.frigate_camera_selections('other')[0]['detect_width'])

    def test_unowned_alias_conflict_is_reported_without_claiming(self):
        key = frigate_camera_key(self.camera_uuid)
        self.client.current_raw_paths["go2rtc"]["streams"][key + "_record"] = ["rtsp://synthetic.invalid/live"]
        reconcile_frigate(self.repository, self.target, client_factory=lambda _: self.client)
        self.assertEqual(self.repository.frigate_camera_selections(self.target.target_id)[0]["sync_error"], "stream_resource_conflict")
        self.assertIsNone(self.repository.frigate_binding(self.target.target_id, self.camera_uuid))
        self.assertEqual(self.client.config_writes, [])

    def test_reconcile_preserves_frigate_owned_camera_settings(self) -> None:
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        key = frigate_camera_key(self.camera_uuid)
        self.client.current_config["cameras"][key].update(
            {
                "enabled": False,
                "zones": {"walkway": {"coordinates": "0,0,1,1"}},
                "record": {"retain": {"days": 14}},
            }
        )
        with self.repository.connect() as connection:
            connection.execute(
                "UPDATE cameras SET display_name='Renamed entrance' WHERE camera_uuid=?",
                (self.camera_uuid,),
            )
            connection.commit()

        result = reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )

        camera = self.client.current_config["cameras"][key]
        self.assertEqual(result, {"applied": 1, "pending": 0})
        self.assertEqual(camera["friendly_name"], "Renamed entrance")
        self.assertFalse(camera["enabled"])
        self.assertEqual(camera["zones"], {"walkway": {"coordinates": "0,0,1,1"}})
        self.assertEqual(camera["record"], {"retain": {"days": 14}})

    def test_reconcile_removes_camera_fps_to_restore_global_inheritance(self) -> None:
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        key = frigate_camera_key(self.camera_uuid)
        self.client.current_config["cameras"][key]["detect"]["fps"] = 12
        self.client.current_raw_config["cameras"][key]["detect"]["fps"] = 12

        result = reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(result, {"applied": 1, "pending": 0})
        self.assertNotIn("fps", self.client.current_config["cameras"][key]["detect"])
        self.assertNotIn("fps", self.client.current_raw_config["cameras"][key]["detect"])
        self.assertTrue(
            any(
                update.get("cameras", {}).get(key, {}).get("detect", {}).get("fps") == ""
                for update, _topic in self.client.config_writes
            )
        )

    def test_camadmiral_disable_and_enable_are_applied_without_losing_settings(self) -> None:
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        key = frigate_camera_key(self.camera_uuid)
        self.client.current_config["cameras"][key]["zones"] = {
            "walkway": {"coordinates": "0,0,1,1"}
        }
        self.repository.set_camera_enabled(self.camera_uuid, False)

        disabled = reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(disabled, {"applied": 1, "pending": 0})
        self.assertFalse(self.client.current_config["cameras"][key]["enabled"])
        self.assertFalse(self.client.runtime_enabled[key])
        binding = self.repository.frigate_binding(self.target.target_id, self.camera_uuid)
        self.assertFalse(binding["camera_enabled_applied"])

        self.repository.set_camera_enabled(self.camera_uuid, True)
        enabled = reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )

        self.assertEqual(enabled, {"applied": 1, "pending": 0})
        self.assertTrue(self.client.current_config["cameras"][key]["enabled"])
        self.assertTrue(self.client.runtime_enabled[key])
        self.assertIn(
            (
                {"cameras": {key: {"enabled": True}}},
                f"config/cameras/{key}/enabled",
            ),
            self.client.config_writes,
        )
        self.assertEqual(
            self.client.current_config["cameras"][key]["zones"],
            {"walkway": {"coordinates": "0,0,1,1"}},
        )
        binding = self.repository.frigate_binding(self.target.target_id, self.camera_uuid)
        self.assertTrue(binding["camera_enabled_applied"])

    def test_existing_manual_frigate_disable_is_not_claimed_by_camadmiral(self) -> None:
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        key = frigate_camera_key(self.camera_uuid)
        self.client.current_config["cameras"][key]["enabled"] = False
        self.repository.set_camera_enabled(self.camera_uuid, False)

        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )
        binding = self.repository.frigate_binding(self.target.target_id, self.camera_uuid)
        self.assertTrue(binding["camera_enabled_applied"])

        self.repository.set_camera_enabled(self.camera_uuid, True)
        reconcile_frigate(
            self.repository,
            self.target,
            client_factory=lambda _target: self.client,
        )

        self.assertFalse(self.client.current_config["cameras"][key]["enabled"])


if __name__ == "__main__":
    unittest.main()
