from __future__ import annotations

import asyncio
import ipaddress
import json
import hashlib
import logging
import os
import re
import secrets
import socket
import threading
import time
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field, field_validator
from websockets.asyncio.client import connect as websocket_connect
from websockets.exceptions import ConnectionClosed

from .auth import AdminAuthenticator
from .frigate_discovery import discover_local_frigates
from .config import SecretConfigurationError, database_path, read_secret_file, settings
from .crypto import load_master_key
from .diagnostics import snapshot
from .discovery import (
    LanInterface,
    MAX_SCAN_HOSTS,
    custom_scan_subnet,
    normalize_private_scan_subnet,
    private_lan_interfaces,
    read_arp_table,
    routed_scan_interface,
)
from .frigate import (
    FrigateApiError,
    FrigateClient,
    FrigateTarget,
    frigate_camera_configuration,
    frigate_restart_required,
    full_sync_frigate,
    full_sync_preview as preview_frigate_full_sync,
    load_frigate_targets,
    media_host_for_mode,
    normalize_frigate_api_url,
    reconcile_frigate,
    remove_frigate_camera,
)
from .media import (
    MEDIA_LOCK,
    authenticated_rtsp_uri,
    ProbeResult,
    RelayHealthMonitor,
    RelayRuntimeActivityMonitor,
    SnapshotError,
    go2rtc_websocket_url,
    probe_source,
    reconcile_and_probe,
    reconcile_runtime_drift,
    reconcile_streams,
    replace_streams,
    snapshot_frame,
)
from .onvif_client import (
    OnvifInspectionError,
    continuous_move,
    create_preset,
    device_service_url,
    discover_ptz_service,
    get_presets,
    goto_preset,
    inspect_onvif_candidate,
    ptz_capabilities,
    select_ptz_profile,
)
from .onvif_client import stop as ptz_stop
from .notifications import TelegramClient, TelegramError, notification_text, pairing_message
from .roles import select_stream_roles
from .rtsp_catalog import CatalogCandidate, CatalogError, catalog_candidates
from .inventory import inventory_summary
from .recovery import recover_inventory_addresses
from .watchdog import StalledVideoWatchdog
from .camera_identity import (discover_identity, enrich_existing_imports,
                              linked_candidate, physical_identity, same_identity)
from .scan_state import preserve_inventory
from .storage import CameraRepository, SourceAlreadyAssignedError

app = FastAPI(
    title="CamAdmiral Discovery Preview",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

INDEX = Path(__file__).with_name("index.html")
ICON = Path(__file__).parents[1] / "reefy" / "icon.png"
SCAN_REQUEST = Path("/run/camadmiral/scan-request.json")
SCAN_STATE = Path("/run/camadmiral/scan-state.json")
INVENTORY = settings().storage.inventory
REPOSITORY: CameraRepository | None = None
REPOSITORY_LOCK = threading.Lock()
FRIGATE_LOCK = threading.Lock()
FRIGATE_CAMERA_JOBS_LOCK = threading.Lock()
FRIGATE_CAMERA_JOBS: set[tuple[str, str]] = set()
LOGGER = logging.getLogger(__name__)
SCAN_REQUEST_LOCK = threading.Lock()
RELAY_HEALTH_MONITOR = RelayHealthMonitor()
RELAY_RUNTIME_ACTIVITY_MONITOR = RelayRuntimeActivityMonitor()
RELAY_RUNTIME_POLL_FAILURE_ACTIVE = False
STALLED_VIDEO_WATCHDOG = StalledVideoWatchdog()
HEALTH_INTERVAL = max(10.0, float(os.environ.get("CAMADMIRAL_HEALTH_INTERVAL", "10")))
RUNTIME_RECONCILE_INTERVAL = max(
    2.0,
    float(os.environ.get("CAMADMIRAL_RUNTIME_RECONCILE_INTERVAL", "5")),
)
RECOVERY_SCAN_INTERVAL = max(
    60.0,
    float(os.environ.get("CAMADMIRAL_RECOVERY_SCAN_INTERVAL", "300")),
)
RECOVERY_SCAN_ATTEMPTS: dict[str, float] = {}
RECOVERY_SCAN_ATTEMPT_COUNTS: dict[str, int] = {}
RECOVERY_SCAN_FAST_RETRY_INTERVAL = 10.0
# Cameras commonly take one or two minutes to finish rebooting. Keep the
# targeted identity scan on its inexpensive fast cadence through that window
# before returning to the normal background interval.
RECOVERY_SCAN_FAST_RETRIES = 12
RECOVERY_SCAN_PAUSED_UNTIL = 0.0
MANUAL_SCAN_PRIORITY_WINDOW = 30.0
FRIGATE_RECONCILE_INTERVAL = 30.0
NOTIFICATION_INTERVAL = 5.0
DIRECT_RTSP_DNS_TIMEOUT = max(
    0.1,
    float(os.environ.get("CAMADMIRAL_DIRECT_RTSP_DNS_TIMEOUT", "3")),
)
DIRECT_RTSP_DNS_RESOLVER = ThreadPoolExecutor(
    max_workers=2,
    thread_name_prefix="camadmiral-dns",
)
RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _admin_password() -> bytes | None:
    return read_secret_file(settings().secrets.admin_password_file)


ADMIN_AUTH = AdminAuthenticator(_admin_password)


@app.middleware("http")
async def require_admin_authentication(request: Request, call_next):
    if request.url.path == "/healthz" or request.url.path.startswith("/api/v1/"):
        return await call_next(request)
    client = request.client.host if request.client else "unknown"
    decision = ADMIN_AUTH.authenticate(client, request.headers.get("Authorization"))
    if decision.allowed:
        return await call_next(request)
    headers = {"WWW-Authenticate": 'Basic realm="CamAdmiral", charset="UTF-8"'}
    if decision.retry_after is not None:
        headers["Retry-After"] = str(decision.retry_after)
    return Response(status_code=decision.status_code, headers=headers)


class AdoptionRequest(BaseModel):
    username: str = Field(default="", max_length=128)
    password: str = Field(default="", max_length=512)
    allow_factory_credentials: bool = False


class RtspSourceRequest(BaseModel):
    label: str = Field(default="", max_length=80)
    url: str = Field(min_length=1, max_length=2048)


class RtspAdoptionRequest(BaseModel):
    display_name: str = Field(default="", max_length=160)
    username: str = Field(default="", max_length=128)
    password: str = Field(default="", max_length=512)
    sources: list[RtspSourceRequest] = Field(default_factory=list, max_length=2)


class DirectRtspCameraRequest(BaseModel):
    display_name: str = Field(min_length=1, max_length=160)
    username: str = Field(default="", max_length=128)
    password: str = Field(default="", max_length=512)
    sources: list[RtspSourceRequest] = Field(min_length=1, max_length=2)


class CameraUpdateRequest(BaseModel):
    display_name: str = Field(min_length=1, max_length=160)


class CameraEnabledRequest(BaseModel):
    enabled: bool


class CameraPresetRequest(BaseModel):
    name: str = Field(min_length=1, max_length=64)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not value.strip() or re.search(r"[\x00-\x1f\ud800-\udfff\ufffe\uffff]", value):
            raise ValueError("Enter a valid preset name")
        return value.strip()


class CameraPtzMoveRequest(BaseModel):
    pan: float = Field(ge=-1.0, le=1.0)
    tilt: float = Field(ge=-1.0, le=1.0)
    zoom: float = Field(default=0.0, ge=-1.0, le=1.0)


class CameraNotificationsRequest(BaseModel):
    silenced: bool


class CameraStreamAddressRequest(BaseModel):
    address_mode: Literal["lan", "localhost"]


class CameraStreamSettingsRequest(BaseModel):
    enabled: list[str] = Field(max_length=128)
    roles: dict[str, str]


class CameraCredentialRequest(BaseModel):
    username: str = Field(default="", max_length=128)
    password: str = Field(default="", max_length=512)


class ExplicitAddressRequest(BaseModel):
    address: str = Field(min_length=7, max_length=45)


class CameraIdentityRequest(ExplicitAddressRequest):
    confirm: bool = False
    endpoint_reference: str | None = Field(default=None, max_length=512)
    mac: str | None = Field(default=None, max_length=32)


class DiscoveryNetworksRequest(BaseModel):
    selected_subnets: list[str] = Field(default_factory=list, max_length=64)
    custom_subnets: list[str] | None = Field(default=None, max_length=64)


class NotificationSettingsRequest(BaseModel):
    # Retained for compatibility with existing clients. Telegram alerts are
    # enabled whenever a bot is configured, so callers no longer need to send it.
    enabled: bool = True
    telegram_bot_token: str | None = Field(default=None, min_length=20, max_length=256)


class FrigateTargetRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    api_url: str = Field(min_length=1, max_length=512)
    audio_mode: Literal["preserve", "video_only"] = "video_only"


class FrigateTargetUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    api_url: str | None = Field(default=None, min_length=1, max_length=512)
    audio_mode: Literal["preserve", "video_only"] | None = None


class FrigateCameraSyncRequest(BaseModel):
    address_mode: Literal["lan", "localhost"] = "lan"
    detect_width: int | None = Field(default=None, ge=16, le=8192, multiple_of=2, strict=True)
    detect_height: int | None = Field(default=None, ge=16, le=8192, multiple_of=2, strict=True)


class FrigateTargetAddressRequest(BaseModel):
    address_mode: Literal["lan", "localhost"]


class FrigateImportRequest(BaseModel):
    selected: list[str] = Field(min_length=1, max_length=256)
    keep_existing: list[str] = Field(default_factory=list, max_length=256)
    allow_restart: bool = False


class FrigateImportRollbackRequest(BaseModel):
    camera_key: str = Field(min_length=1, max_length=256)
    allow_restart: bool = False


FACTORY_ONVIF_USERNAME = "admin"
FACTORY_ONVIF_PASSWORD = "admin"


def _factory_credentials(username: str, password: str) -> bool:
    return username.lower() == FACTORY_ONVIF_USERNAME and password == FACTORY_ONVIF_PASSWORD


def _factory_credentials_response() -> JSONResponse:
    return _secured_json(
        {
            "status": "factory_credentials_available",
            "message": (
                "This camera's ONVIF service accepts the factory credentials admin/admin. "
                "Anyone on this network may be able to access it."
            ),
        },
        status_code=409,
    )


def _repository(*, required: bool = False) -> CameraRepository | None:
    global REPOSITORY
    if REPOSITORY is not None:
        return REPOSITORY
    with REPOSITORY_LOCK:
        if REPOSITORY is not None:
            return REPOSITORY
        try:
            repository = CameraRepository(database_path(), load_master_key())
            repository.migrate()
            from .frigate_import import ImportStore
            ImportStore(repository).interrupt_jobs()
        except SecretConfigurationError:
            if required:
                raise
            return None
        REPOSITORY = repository
    return repository


def _camera_connectivity_status(device: dict[str, object]) -> str:
    """Resolve current camera connectivity without trusting a stale LAN scan.

    Discovery remains authoritative for unadopted cameras and cameras whose
    media has not yet been observed. Once an adopted role stream is observed,
    its current media result is newer and more useful than the last scan.
    """
    discovered = "online" if device.get("status") == "online" else "offline"
    adoption = device.get("adoption")
    if not isinstance(adoption, dict):
        return discovered
    if adoption.get("enabled") is False:
        return "disabled"
    if device.get("status") == "unknown":
        discovered = "unknown"

    all_streams = adoption.get("streams") or []
    if not isinstance(all_streams, list):
        return discovered
    role_streams = {
        str(stream_uuid)
        for stream_uuid in (adoption.get("roles") or {}).values()
        if stream_uuid
    }
    streams = (
        [
            stream
            for stream in all_streams
            if isinstance(stream, dict)
            and str(stream.get("stream_uuid")) in role_streams
        ]
        if role_streams
        else [stream for stream in all_streams if isinstance(stream, dict)]
    )
    if not streams:
        return discovered

    observed = [
        str(stream.get("health_status") or "unknown")
        for stream in streams
        if stream.get("health_status") not in {None, "", "unknown"}
    ]
    if not observed:
        return discovered
    if all(status == "offline" for status in observed):
        return "offline"
    return "online"


def _decorate_adoptions(state: dict[str, object]) -> dict[str, object]:
    repository = _repository()
    if repository is None:
        return state
    adoptions = repository.adoption_map()
    identity_links = repository.camera_identity_links()
    # A physical device can back multiple logical RTSP channels. Project each
    # linked adoption without changing scanner IDs, camera IDs or stream IDs.
    projected = []
    candidates = {str(d.get('candidate_uuid')): d for d in state.get('devices', [])}
    owners_by_physical = {}
    for candidate_uuid, adoption in adoptions.items():
        if str(adoption.get('camera_uuid')) not in identity_links:
            continue
        physical = linked_candidate(adoption, candidates, identity_links, candidate_uuid)
        if physical:
            owners_by_physical.setdefault(str(physical['candidate_uuid']), []).append((candidate_uuid, physical))
    projected_ids = set()
    for device in state.get('devices', []):
        owners = owners_by_physical.get(str(device.get('candidate_uuid')), [])
        if not owners or device.get('candidate_uuid') in adoptions:
            own = next((physical for candidate_uuid, physical in owners if candidate_uuid == device.get('candidate_uuid')), device)
            projected.append(own)
        for candidate_uuid, physical in owners:
            if candidate_uuid != device.get('candidate_uuid') and candidate_uuid not in projected_ids:
                projected.append({**physical, 'candidate_uuid': candidate_uuid})
                projected_ids.add(candidate_uuid)
    state['devices'] = projected
    blocked_records = repository.blocked_devices()
    blocked_by_identity = {
        str(record["onvif_identity"]): record
        for record in blocked_records
        if record.get("onvif_identity")
    }
    blocked_by_mac = {
        str(record["mac"]): record
        for record in blocked_records
        if record.get("mac")
    }
    visible_blocks: set[str] = set()
    frigate_bindings = [
        (
            target,
            {
                str(selection["camera_uuid"]): selection
                for selection in repository.frigate_camera_selections(target.target_id)
            },
            {
                str(binding["camera_uuid"]): binding
                for binding in repository.frigate_bindings(target.target_id)
            },
        )
        for target in load_frigate_targets(repository)
    ]

    def decorate_adoption(adoption: dict[str, object]) -> None:
        camera_uuid = adoption.get("camera_uuid")
        frame = RELAY_HEALTH_MONITOR.cached_frame(str(camera_uuid)) if camera_uuid else None
        adoption["thumbnail_captured_at"] = frame.captured_at if frame is not None else None
        adoption["frigate"] = []
        for target, selections_by_camera, bindings_by_camera in frigate_bindings:
            binding = bindings_by_camera.get(str(adoption["camera_uuid"]))
            address_mode = (
                str(target.address_mode)
                if target.address_mode is not None
                else selections_by_camera.get(str(adoption["camera_uuid"]), {}).get("address_mode", "lan")
            )
            selected = str(adoption["camera_uuid"]) in selections_by_camera
            target_status = {
                "target_id": target.target_id,
                "target": target.name,
                "selected": selected,
                "address_mode": address_mode,
                "status": (
                    binding["status"]
                    if selected and binding is not None
                    else "pending" if selected else "not_synced"
                ),
            }
            if selected and binding is not None and binding.get("last_error_code"):
                target_status["error_code"] = binding["last_error_code"]
            selection = selections_by_camera.get(str(camera_uuid), {})
            if selection.get("detect_width") is not None:
                target_status["detect_width"] = selection["detect_width"]
                target_status["detect_height"] = selection["detect_height"]
            if selected and selection.get("sync_error"):
                target_status.update(status="error", error_code=selection["sync_error"])
            adoption["frigate"].append(target_status)

    matched_adoptions: set[str] = set()
    for device in state.get("devices", []):
        onvif = device.get("onvif") or {}
        onvif_identity = str(onvif.get("endpoint_reference") or "").strip().lower()
        mac = str(device.get("mac") or "").strip().lower()
        identity_match = blocked_by_identity.get(onvif_identity) if onvif_identity else None
        mac_match = blocked_by_mac.get(mac) if mac else None
        blocked = identity_match or mac_match
        if identity_match is not None and mac_match is not None and identity_match is not mac_match:
            blocked = None
        if blocked is not None:
            device["blocked"] = True
            device["block_uuid"] = blocked["block_uuid"]
            visible_blocks.add(str(blocked["block_uuid"]))
        candidate_uuid = device.get("candidate_uuid")
        if candidate_uuid in adoptions:
            adoption = adoptions[candidate_uuid]
            decorate_adoption(adoption)
            device["adoption"] = adoption
            device["display_name"] = adoption["display_name"]
            device["camera_origin"] = adoption.get("camera_origin", "discovery")
            matched_adoptions.add(str(candidate_uuid))
    devices = state.setdefault("devices", [])
    for candidate_uuid, adoption in adoptions.items():
        if candidate_uuid in matched_adoptions:
            continue
        # The scan is a source of physical observations, not the adoption list.
        # A saved URI supplies a host but cannot prove discovery or reachability.
        origin = adoption.get("camera_origin", "discovery")
        direct = origin == "direct"
        decorate_adoption(adoption)
        streams = adoption.get("streams") or []
        source_uri = str(streams[0].get("uri") or "") if streams else ""
        try:
            source = urllib.parse.urlsplit(source_uri)
            source_host = source.hostname or ""
            source_port = source.port or 554
        except ValueError:
            source_host = ""
            source_port = 554
        physical = linked_candidate(adoption, candidates, identity_links, candidate_uuid)
        devices.append(
            {
                **(physical or {}),
                "candidate_uuid": candidate_uuid,
                "display_name": adoption["display_name"],
                "ip": physical.get('ip') if physical else source_host,
                "mac": physical.get('mac') if physical else None,
                "onvif": physical.get('onvif') if physical else None,
                "rtsp": [{"port": source_port, "verified": True}] if direct else (physical or {}).get("rtsp", []),
                "status": (physical or {}).get("status", "online" if direct else "unknown"),
                "camera_origin": origin,
                "adoption": adoption,
            }
        )
    for blocked in blocked_records:
        if str(blocked["block_uuid"]) in visible_blocks:
            continue
        onvif_identity = blocked.get("onvif_identity")
        devices.append(
            {
                "candidate_uuid": blocked.get("candidate_uuid") or f'blocked:{blocked["block_uuid"]}',
                "display_name": blocked["display_name"],
                "ip": blocked.get("last_ip"),
                "mac": blocked.get("mac"),
                "onvif": (
                    {"endpoint_reference": onvif_identity, "service_urls": []}
                    if onvif_identity
                    else None
                ),
                "rtsp": [],
                "status": "offline",
                "blocked": True,
                "block_uuid": blocked["block_uuid"],
            }
        )
    for device in devices:
        device["connectivity_status"] = _camera_connectivity_status(device)
    visible_devices = [device for device in devices if not device.get("blocked")]
    summary = dict(state.get("summary") or {})
    summary.update(
        {
            "devices": len(visible_devices),
            **{
                key: sum(device["connectivity_status"] == key for device in visible_devices)
                for key in ("online", "offline", "disabled", "unknown")
            },
            "blocked": len(blocked_records),
        }
    )
    state["summary"] = summary
    return state


def _reconcile_media(*, wait: bool = True) -> bool:
    repository = _repository()
    if repository is None or not MEDIA_LOCK.acquire(blocking=wait):
        return False
    try:
        reconcile_and_probe(repository)
        return True
    except Exception as exc:
        print(f"media: reconciliation failed ({type(exc).__name__})", flush=True)
        return False
    finally:
        MEDIA_LOCK.release()


def _media_health_cycle() -> bool:
    repository = _repository()
    if repository is None:
        return False
    MEDIA_LOCK.acquire()
    try:
        _queue_targeted_recovery_scan(repository)
        RELAY_HEALTH_MONITOR.probe(repository)
        _queue_targeted_recovery_scan(repository)
        _observe_inventory_identities(repository)
        return True
    except Exception as exc:
        print(f"media: health probe failed ({type(exc).__name__})", flush=True)
        return False
    finally:
        MEDIA_LOCK.release()


def _media_health_loop() -> None:
    delay = HEALTH_INTERVAL
    while True:
        time.sleep(delay)
        started = time.monotonic()
        _media_health_cycle()
        delay = max(0.1, HEALTH_INTERVAL - (time.monotonic() - started))


def _targeted_recovery_cycle() -> bool:
    global RELAY_RUNTIME_POLL_FAILURE_ACTIVE
    repository = _repository()
    if repository is None:
        return False
    try:
        runtime_stalled_camera_uuids = RELAY_RUNTIME_ACTIVITY_MONITOR.poll(repository)
    except Exception as exc:
        RELAY_RUNTIME_ACTIVITY_MONITOR.reset()
        if not RELAY_RUNTIME_POLL_FAILURE_ACTIVE:
            print(
                f"media: runtime activity poll failed ({type(exc).__name__})",
                flush=True,
            )
        RELAY_RUNTIME_POLL_FAILURE_ACTIVE = True
        return False
    RELAY_RUNTIME_POLL_FAILURE_ACTIVE = False
    if not runtime_stalled_camera_uuids:
        return False
    try:
        return _queue_targeted_recovery_scan(
            repository,
            runtime_stalled_camera_uuids=runtime_stalled_camera_uuids,
        )
    except Exception as exc:
        print(
            f"media: recovery scan scheduling failed ({type(exc).__name__})",
            flush=True,
        )
        return False


def _targeted_recovery_loop() -> None:
    while True:
        time.sleep(1)
        _targeted_recovery_cycle()


def _observation_matches_saved_sources(
    candidate: dict[str, object],
    adoption: dict[str, object],
) -> bool:
    if candidate.get("identity_conflict"):
        return False
    try:
        candidate_address = str(ipaddress.ip_address(str(candidate.get("ip") or "")))
    except ValueError:
        return False
    streams = adoption.get("streams") or []
    if not isinstance(streams, list) or not streams:
        return False
    source_hosts: list[str] = []
    for stream in streams:
        if isinstance(stream, dict) and not stream.get("enabled", True):
            continue
        if not isinstance(stream, dict) or not stream.get("uri"):
            return False
        try:
            source_host = urllib.parse.urlsplit(str(stream["uri"])).hostname
        except ValueError:
            return False
        if not source_host:
            return False
        try:
            source_hosts.append(str(ipaddress.ip_address(source_host)))
        except ValueError:
            source_hosts.append(source_host.lower())
    return all(source_host == candidate_address for source_host in source_hosts)


def _observe_inventory_identities(repository: CameraRepository) -> None:
    candidates = _inventory_candidates()
    adoptions = repository.adoption_map()
    identity_links = repository.camera_identity_links()
    observations = [
        (str(adoption["camera_uuid"]), candidate)
        for candidate_uuid, adoption in adoptions.items()
        if (candidate := linked_candidate(adoption, candidates, identity_links, candidate_uuid))
        and _observation_matches_saved_sources(candidate, adoption)
    ]
    advance_existing = {
        camera_uuid
        for camera_uuid, candidate in observations
        if candidate.get("status") == "online"
    }
    repository.observe_inventory_identities(
        observations,
        advance_existing_camera_uuids=advance_existing,
    )


def _media_runtime_reconciliation_loop() -> None:
    while True:
        time.sleep(RUNTIME_RECONCILE_INTERVAL)
        repository = _repository()
        if repository is None or not MEDIA_LOCK.acquire(blocking=False):
            continue
        try:
            try:
                recovery_results = recover_inventory_addresses(repository, INVENTORY)
                for result in recovery_results:
                    print(
                        "media: address recovery "
                        f"camera={result.camera_uuid} status={result.status} "
                        f"from={result.previous_address} to={result.current_address}",
                        flush=True,
                    )
                if any(result.status == "recovered" for result in recovery_results):
                    _queue_frigate_reconciliation(wait=True)
            except Exception as exc:
                print(
                    f"media: address recovery failed ({type(exc).__name__})",
                    flush=True,
                )
            try:
                STALLED_VIDEO_WATCHDOG.cycle(repository)
            except Exception as exc:
                print('media-watchdog: ' + json.dumps({'event': 'cycle_failed',
                      'error_type': type(exc).__name__}), flush=True)
            try:
                enrich_existing_imports(repository, INVENTORY)
            except Exception:
                pass
            try:
                if reconcile_runtime_drift(repository):
                    print("media: restored managed streams after runtime drift", flush=True)
            except Exception:
                pass
        finally:
            MEDIA_LOCK.release()


def _reconcile_frigate(*, wait: bool = True) -> None:
    repository = _repository()
    if repository is None or not FRIGATE_LOCK.acquire(blocking=wait):
        return
    try:
        targets = load_frigate_targets(repository)
        if not targets:
            return
        for target in targets:
            if not repository.selected_frigate_camera_uuids(target.target_id):
                continue
            try:
                # Finish a shared relay update before reconnecting downstream
                # capture, and prevent another reset during that recovery.
                with MEDIA_LOCK:
                    reconcile_frigate(
                        repository,
                        target,
                        media_host_resolver=lambda mode: media_host_for_mode(INVENTORY, mode),
                        allow_restart=False,
                    )
            except FrigateApiError as exc:
                for selected_uuid in repository.selected_frigate_camera_uuids(target.target_id):
                    repository.set_frigate_selection_error(target.target_id, selected_uuid, exc.code)
                repository.record_frigate_target_check(
                    target.target_id,
                    status="error",
                    error_code=exc.code,
                )
                print(
                    f"frigate[{target.target_id}]: reconciliation deferred ({exc.code})",
                    flush=True,
                )
            else:
                repository.record_frigate_target_check(target.target_id, status="connected")
    except Exception as exc:
        print(f"frigate: reconciliation failed ({type(exc).__name__})", flush=True)
    finally:
        FRIGATE_LOCK.release()


def _frigate_reconciliation_loop() -> None:
    while True:
        _reconcile_frigate(wait=False)
        time.sleep(FRIGATE_RECONCILE_INTERVAL)


def _queue_frigate_reconciliation(*, wait: bool = False) -> None:
    threading.Thread(
        target=_reconcile_frigate,
        kwargs={"wait": wait},
        name="frigate-reconcile-now",
        daemon=True,
    ).start()


def _sync_frigate_camera_job(target_id: str, camera_uuid: str) -> None:
    job = (target_id, camera_uuid)
    repository: CameraRepository | None = None
    try:
        repository = _repository()
        if repository is None:
            return
        FRIGATE_LOCK.acquire()
        try:
            current = repository.frigate_target(target_id)
            if current is None:
                return
            target = FrigateTarget(target_id, str(current["name"]), str(current["api_url"]))
            try:
                with MEDIA_LOCK:
                    reconcile_frigate(
                        repository,
                        target,
                        media_host_resolver=lambda mode: media_host_for_mode(INVENTORY, mode),
                        camera_uuid=camera_uuid,
                        # This job is queued only by the explicit Sync cameras action.
                        allow_restart=True,
                    )
            except FrigateApiError as exc:
                repository.set_frigate_selection_error(target_id, camera_uuid, exc.code)
                repository.record_frigate_target_check(
                    target_id,
                    status="error",
                    error_code=exc.code,
                )
                print(
                    f"frigate[{target_id}]: camera synchronization deferred ({exc.code})",
                    flush=True,
                )
            else:
                repository.record_frigate_target_check(target_id, status="connected")
        finally:
            FRIGATE_LOCK.release()
    except Exception as exc:
        try:
            if repository is not None and repository.frigate_binding(target_id, camera_uuid):
                repository.complete_frigate_attempt(
                    target_id,
                    camera_uuid,
                    status="error",
                    error_code="verification_failed",
                )
        except Exception:
            pass
        print(
            f"frigate[{target_id}]: camera synchronization failed ({type(exc).__name__})",
            flush=True,
        )
    finally:
        with FRIGATE_CAMERA_JOBS_LOCK:
            FRIGATE_CAMERA_JOBS.discard(job)


def _queue_frigate_camera_reconciliation(target_id: str, camera_uuid: str) -> bool:
    job = (target_id, camera_uuid)
    with FRIGATE_CAMERA_JOBS_LOCK:
        if job in FRIGATE_CAMERA_JOBS:
            return False
        FRIGATE_CAMERA_JOBS.add(job)
    try:
        threading.Thread(
            target=_sync_frigate_camera_job,
            args=job,
            name="frigate-camera-sync",
            daemon=True,
        ).start()
    except Exception:
        with FRIGATE_CAMERA_JOBS_LOCK:
            FRIGATE_CAMERA_JOBS.discard(job)
        raise
    return True


def _notification_settings_payload(repository: CameraRepository) -> dict[str, object]:
    payload = repository.notification_settings()
    credentials = repository.notification_credentials()
    if credentials and credentials.get("pairing_token") and credentials.get("bot_username"):
        expires_at = credentials.get("pairing_expires_at")
        if expires_at:
            expires = datetime.fromisoformat(str(expires_at).replace("Z", "+00:00"))
            if expires > datetime.now(timezone.utc):
                username = urllib.parse.quote(str(credentials["bot_username"]), safe="_")
                token = urllib.parse.quote(str(credentials["pairing_token"]), safe="-_")
                payload["connect_url"] = f"https://t.me/{username}?start={token}"
                payload["pairing_expires_at"] = expires.isoformat()
    return payload


def _poll_telegram_pairing(repository: CameraRepository, credentials: dict[str, object]) -> None:
    token = credentials.get("bot_token")
    pairing_token = credentials.get("pairing_token")
    expires_at = credentials.get("pairing_expires_at")
    if not token or not pairing_token or credentials.get("chat_id") or not expires_at:
        return
    expires = datetime.fromisoformat(str(expires_at).replace("Z", "+00:00"))
    if expires <= datetime.now(timezone.utc):
        return
    updates = TelegramClient(str(token)).updates(credentials.get("update_offset"))
    next_offset = credentials.get("update_offset")
    for update in updates:
        update_id = update.get("update_id")
        if isinstance(update_id, int):
            next_offset = max(int(next_offset or 0), update_id + 1)
        destination = pairing_message(update, str(pairing_token))
        if destination is not None:
            repository.complete_telegram_pairing(
                chat_id=destination[0],
                chat_label=destination[1],
                update_offset=int(next_offset or 0),
            )
            return
    if next_offset is not None and next_offset != credentials.get("update_offset"):
        repository.update_telegram_offset(int(next_offset))


def _deliver_notification(
    repository: CameraRepository,
    credentials: dict[str, object],
    item: dict[str, object],
) -> None:
    token = credentials.get("bot_token")
    chat_id = credentials.get("chat_id")
    if not token or not chat_id:
        return
    try:
        message_id = TelegramClient(str(token)).send(
            str(chat_id),
            notification_text(str(item["event_type"]), dict(item["payload"])),
        )
    except TelegramError as exc:
        repository.fail_notification_delivery(
            str(item["outbox_uuid"]),
            error_code=exc.code,
            retry_after_seconds=exc.retry_after_seconds,
        )
        raise
    repository.complete_notification_delivery(
        str(item["outbox_uuid"]),
        message_id=message_id,
    )


def _notification_loop() -> None:
    while True:
        time.sleep(NOTIFICATION_INTERVAL)
        repository = _repository()
        if repository is None:
            continue
        credentials = repository.notification_credentials()
        if credentials is None or not credentials.get("bot_token"):
            continue
        try:
            if not credentials.get("chat_id"):
                _poll_telegram_pairing(repository, credentials)
                continue
            if not credentials.get("enabled"):
                continue
            for item in repository.due_notifications():
                try:
                    _deliver_notification(repository, credentials, item)
                except TelegramError:
                    continue
        except Exception as exc:
            print(f"notifications: delivery deferred ({type(exc).__name__})", flush=True)


def _queue_targeted_recovery_scan(
    repository: CameraRepository,
    *,
    runtime_stalled_camera_uuids: set[str] | None = None,
) -> bool:
    now = time.monotonic()
    if now < RECOVERY_SCAN_PAUSED_UNTIL:
        return False
    if SCAN_REQUEST.exists():
        return False
    state = _read_scan_state()
    if state.get("status") in {"queued", "running"}:
        return False
    try:
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        inventory = {'devices': []}
    candidates = {
        str(candidate.get("candidate_uuid")): candidate
        for candidate in inventory.get("devices", [])
        if candidate.get("candidate_uuid")
    }
    adoptions = repository.adoption_map()
    identity_links = repository.camera_identity_links()
    for candidate_uuid in set(RECOVERY_SCAN_ATTEMPTS) - set(adoptions):
        RECOVERY_SCAN_ATTEMPTS.pop(candidate_uuid, None)
        RECOVERY_SCAN_ATTEMPT_COUNTS.pop(candidate_uuid, None)
    if runtime_stalled_camera_uuids is None:
        runtime_stalled_camera_uuids = (
            RELAY_RUNTIME_ACTIVITY_MONITOR.stalled_camera_uuids
        )
    eligible_targets: list[tuple[bool, float, str, dict[str, object]]] = []
    for candidate_uuid, adoption in sorted(adoptions.items()):
        if not adoption.get("enabled", True):
            RECOVERY_SCAN_ATTEMPTS.pop(candidate_uuid, None)
            RECOVERY_SCAN_ATTEMPT_COUNTS.pop(candidate_uuid, None)
            continue
        candidate = linked_candidate(adoption, candidates, identity_links, candidate_uuid) or {}
        streams = [stream for stream in adoption.get("streams", []) if stream.get("enabled", True)]
        candidate_offline = candidate.get("status") == "offline"
        runtime_stalled = (
            str(adoption.get("camera_uuid")) in runtime_stalled_camera_uuids
        )
        needs_recovery = bool(streams) and (
            candidate_offline
            or runtime_stalled
            or any(
                stream.get("health_status") in {"offline", "auth_failed"}
                or stream.get("probe_status")
                not in {None, "pending", "ready", "idle"}
                for stream in streams
            )
        )
        if not needs_recovery:
            RECOVERY_SCAN_ATTEMPTS.pop(candidate_uuid, None)
            RECOVERY_SCAN_ATTEMPT_COUNTS.pop(candidate_uuid, None)
            continue
        previous_attempt = RECOVERY_SCAN_ATTEMPTS.get(candidate_uuid)
        attempt_count = RECOVERY_SCAN_ATTEMPT_COUNTS.get(candidate_uuid, 0)
        fast_retry = candidate_offline or runtime_stalled or any(
            stream.get("health_status") == "offline"
            or stream.get("probe_status") in {"unavailable", "timeout", "error"}
            for stream in streams
        )
        retry_interval = (
            RECOVERY_SCAN_FAST_RETRY_INTERVAL
            if fast_retry and attempt_count <= RECOVERY_SCAN_FAST_RETRIES
            else RECOVERY_SCAN_INTERVAL
        )
        if previous_attempt is not None and now - previous_attempt < retry_interval:
            continue
        if candidate.get("identity_conflict"):
            continue
        onvif = candidate.get("onvif") or {}
        endpoint_reference = onvif.get("endpoint_reference")
        mac = candidate.get("mac")
        if not endpoint_reference and not mac:
            continue
        eligible_targets.append(
            (
                previous_attempt is not None,
                previous_attempt or 0.0,
                candidate_uuid,
                {
                    "candidate_uuid": str(candidate.get('candidate_uuid') or candidate_uuid),
                    "endpoint_reference": endpoint_reference,
                    "mac": mac,
                },
            )
        )
    eligible_targets.sort(key=lambda item: item[:3])
    targets = []
    selected_adoption_ids = set()
    for item in eligible_targets:
        target = item[3]
        identity = {'onvif': {'endpoint_reference': target['endpoint_reference']}, 'mac': target['mac']}
        shared = next((t for t in targets if same_identity(identity,
            {'onvif': {'endpoint_reference': t['endpoint_reference']}, 'mac': t['mac']})), None)
        if shared is not None:
            # Prefer the strongest evidence when channels learned the same
            # physical device through different discovery observations.
            if target['endpoint_reference'] and not shared['endpoint_reference']:
                shared.update(target)
            selected_adoption_ids.add(item[2])
        elif len(targets) < 16:
            targets.append(dict(target))
            selected_adoption_ids.add(item[2])
    if not targets:
        return False
    selected_subnets = _selected_discovery_subnets(repository)
    if not selected_subnets:
        return False
    request = {
        "scan_id": str(uuid.uuid4()),
        "requested_at": datetime.now(timezone.utc).isoformat(),
        "unix_time": time.time(),
        "mode": "targeted",
        "targets": targets,
        "subnets": selected_subnets,
    }
    with SCAN_REQUEST_LOCK:
        if now < RECOVERY_SCAN_PAUSED_UNTIL:
            return False
        state = _read_scan_state()
        if (
            state.get("status") in {"queued", "running"}
            or SCAN_REQUEST.exists()
        ):
            return False
        temporary = SCAN_REQUEST.with_suffix(".tmp")
        temporary.write_text(json.dumps(request), encoding="utf-8")
        temporary.replace(SCAN_REQUEST)
        for candidate_uuid in selected_adoption_ids:
            RECOVERY_SCAN_ATTEMPTS[candidate_uuid] = now
            RECOVERY_SCAN_ATTEMPT_COUNTS[candidate_uuid] = (
                RECOVERY_SCAN_ATTEMPT_COUNTS.get(candidate_uuid, 0) + 1
            )
    return True


@app.on_event("startup")
def start_media_reconciliation() -> None:
    def recover_imports():
        from .frigate_import import recover_handoffs
        repository = _repository(required=False)
        if repository is not None:
            with FRIGATE_LOCK:
                recover_handoffs(repository, _reconcile_media)
    threading.Thread(target=recover_imports, name="frigate-import-recovery", daemon=True).start()
    threading.Thread(
        target=_reconcile_media,
        kwargs={"wait": False},
        name="media-reconcile",
        daemon=True,
    ).start()
    threading.Thread(
        target=_media_runtime_reconciliation_loop,
        name="media-runtime-reconcile",
        daemon=True,
    ).start()
    threading.Thread(
        target=_media_health_loop,
        name="media-health",
        daemon=True,
    ).start()
    threading.Thread(
        target=_targeted_recovery_loop,
        name="media-recovery-scheduler",
        daemon=True,
    ).start()
    threading.Thread(
        target=_frigate_reconciliation_loop,
        name="frigate-reconcile",
        daemon=True,
    ).start()
    threading.Thread(
        target=_notification_loop,
        name="notification-delivery",
        daemon=True,
    ).start()


def _secured_json(payload: dict[str, object], status_code: int = 200) -> JSONResponse:
    return JSONResponse(
        payload,
        status_code=status_code,
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        },
    )


def _consumer_authentication_error(authorization: str | None) -> JSONResponse | None:
    try:
        expected = read_secret_file(settings().secrets.api_token_file, required=True)
    except SecretConfigurationError:
        return _secured_json(
            {"detail": "Consumer API authentication is not configured"},
            status_code=503,
        )
    assert expected is not None
    scheme, separator, supplied = (authorization or "").partition(" ")
    authorized = (
        separator == " "
        and scheme.lower() == "bearer"
        and bool(supplied)
        and len(supplied) <= 8192
        and secrets.compare_digest(supplied.encode("utf-8"), expected)
    )
    if authorized:
        return None
    response = _secured_json({"detail": "Unauthorized"}, status_code=401)
    response.headers["WWW-Authenticate"] = "Bearer"
    return response


def _inventory_candidates() -> dict[str, dict[str, object]]:
    try:
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        return {}
    devices = inventory.get("devices", [])
    if not isinstance(devices, list):
        return {}
    return {
        str(device["candidate_uuid"]): device
        for device in devices
        if isinstance(device, dict) and device.get("candidate_uuid")
    }


def _consumer_stream_state(health_status: object) -> str:
    if health_status == "healthy":
        return "healthy"
    if health_status in {None, "", "unknown"}:
        return "unknown"
    return "unhealthy"


def _consumer_camera_state(streams: list[dict[str, object]], *, enabled: bool = True) -> str:
    if not enabled:
        return "disabled"
    states = [_consumer_stream_state(stream.get("health_status")) for stream in streams]
    if states and all(state == "healthy" for state in states):
        return "online"
    if any(state in {"healthy", "unknown"} for state in states):
        return "degraded"
    return "offline"


def _consumer_video(stream: dict[str, object]) -> dict[str, object]:
    width = int(stream.get("probed_width") or stream.get("width") or 0)
    height = int(stream.get("probed_height") or stream.get("height") or 0)
    fps = float(stream.get("probed_fps") or stream.get("fps") or 0)
    codec = str(stream.get("video_codec") or stream.get("encoding") or "").lower()
    return {"codec": codec, "width": width, "height": height, "fps": fps}


def _consumer_rtsp_base(request: Request) -> str:
    hostname = request.url.hostname or "127.0.0.1"
    host = f"[{hostname}]" if ":" in hostname else hostname
    return f"rtsp://{host}:18554"


def _consumer_onvif(candidate: dict[str, object] | None) -> dict[str, object]:
    onvif = candidate.get("onvif") if candidate else None
    service_urls = onvif.get("service_urls", []) if isinstance(onvif, dict) else []
    service_url = next((str(value) for value in service_urls if value), None)
    return {"available": service_url is not None, "device_service_url": service_url}


@app.get("/api/v1/cameras", include_in_schema=False)
def consumer_cameras(
    request: Request,
    authorization: str | None = Header(default=None),
) -> JSONResponse:
    authentication_error = _consumer_authentication_error(authorization)
    if authentication_error is not None:
        return authentication_error
    try:
        repository = _repository(required=True)
    except SecretConfigurationError:
        return _secured_json({"detail": "Camera inventory is not configured"}, status_code=503)
    assert repository is not None
    candidates = _inventory_candidates()
    rtsp_base = _consumer_rtsp_base(request)
    rtsp_password = repository.rtsp_access_password()
    cameras = []
    for camera in repository.consumer_inventory():
        enabled = bool(camera.get("enabled", True))
        streams = camera["streams"] if enabled else []
        public_streams = []
        for stream in streams:
            public_streams.append(
                {
                    "id": stream["stream_uuid"],
                    "roles": stream["roles"],
                    "state": _consumer_stream_state(stream.get("health_status")),
                    "video": _consumer_video(stream),
                    "downstream": {
                        "protocol": "rtsp",
                        "url": f'{rtsp_base}/{stream["stream_key"]}',
                        "authentication": {
                            "type": "username_password",
                            "username": "camadmiral",
                            "password": rtsp_password,
                        },
                    },
                }
            )
        cameras.append(
            {
                "id": camera["camera_uuid"],
                "name": camera["display_name"],
                "state": _consumer_camera_state(streams, enabled=enabled),
                "onvif": _consumer_onvif(candidates.get(camera["candidate_uuid"])),
                "streams": public_streams,
            }
        )
    return _secured_json({"api_version": "1", "cameras": cameras})


def _camera_adoption(repository: CameraRepository, camera_uuid: str) -> dict[str, object] | None:
    camera = repository.camera(camera_uuid)
    if camera is None:
        return None
    return repository.adoption_for_candidate(str(camera["candidate_uuid"]))


def _validate_saved_camera_sources(
    repository: CameraRepository,
    camera_uuid: str,
) -> tuple[bool, str]:
    sources = repository.managed_stream_sources(
        include_disabled=True,
        camera_uuid=camera_uuid,
        role_bound_only=True,
    )
    if not sources:
        return False, "No saved recording or detection streams are available."
    with ThreadPoolExecutor(max_workers=max(1, min(4, len(sources)))) as executor:
        futures = [
            executor.submit(
                probe_source,
                source["uri"],
                source["username"],
                source["password"],
            )
            for source in sources
        ]
        results = [future.result() for future in futures]
    repository.record_probe_results(
        {source["stream_uuid"]: result for source, result in zip(sources, results)}
    )
    if all(result.status == "ready" for result in results):
        return True, ""
    if any(result.status == "auth_failed" for result in results):
        return False, "Saved camera credentials are no longer accepted."
    return False, "Saved camera streams are unavailable."


def _validate_replacement_credentials(
    repository: CameraRepository,
    camera_uuid: str,
    username: str,
    password: str,
) -> tuple[bool, str, str]:
    adoption = _camera_adoption(repository, camera_uuid)
    if adoption is None:
        return False, "camera_not_found", "Adopted camera not found."
    streams = adoption.get("streams", [])
    if any(stream.get("source_kind") == "onvif" for stream in streams):
        candidate = _find_candidate(str(adoption["candidate_uuid"]))
        if candidate is None or candidate.get("status") != "online":
            return False, "camera_unavailable", "Camera is offline."
        try:
            inspection = inspect_onvif_candidate(
                candidate,
                username=username if username else None,
                password=password if username else None,
            )
        except OnvifInspectionError as exc:
            if exc.code == "credentials_required":
                return False, "credentials_required", "Incorrect username or password."
            if exc.code == "unreachable":
                return False, "camera_unavailable", "Camera is unavailable."
            return False, "validation_failed", "ONVIF credential validation failed."
        returned_tokens = {str(profile["token"]) for profile in inspection.get("profiles", [])}
        required_tokens = {str(token) for token in adoption.get("role_tokens", {}).values()}
        if not required_tokens.issubset(returned_tokens):
            return (
                False,
                "profiles_changed",
                "Camera profiles changed. Inspect and adopt the camera again before replacing credentials.",
            )
    sources = repository.managed_stream_sources(
        include_disabled=True,
        camera_uuid=camera_uuid,
        role_bound_only=True,
    )
    if not sources:
        return False, "media_unavailable", "No saved recording or detection streams are available."
    results = _probe_exact_sources(
        [source["uri"] for source in sources],
        username,
        password,
    )
    if all(result.status == "ready" for result in results):
        return True, "ok", ""
    if any(result.status == "auth_failed" for result in results):
        return False, "credentials_required", "Incorrect username or password."
    return False, "media_unavailable", "Camera streams are unavailable."


@app.get("/internal/cameras/{camera_uuid}/availability", include_in_schema=False)
def camera_availability(camera_uuid: str, window: str = "24h") -> JSONResponse:
    windows = {
        "24h": (24, 48),
        "7d": (24 * 7, 56),
    }
    selected = windows.get(window)
    if selected is None:
        return _secured_json(
            {"status": "invalid_window", "message": "Choose the 24-hour or 7-day view."},
            status_code=422,
        )
    repository = _repository(required=True)
    assert repository is not None
    result = repository.camera_availability(
        camera_uuid,
        hours=selected[0],
        bucket_count=selected[1],
    )
    if result is None:
        raise HTTPException(status_code=404, detail="Adopted camera not found")
    result["window"] = window
    return _secured_json(result)


@app.get("/internal/cameras/{camera_uuid}/identity-history", include_in_schema=False)
def camera_identity_history(camera_uuid: str) -> JSONResponse:
    repository = _repository(required=True)
    assert repository is not None
    periods = repository.camera_identity_history(camera_uuid)
    if periods is None:
        raise HTTPException(status_code=404, detail="Adopted camera not found")
    return _secured_json({"camera_uuid": camera_uuid, "periods": periods})


@app.get("/internal/incidents", include_in_schema=False)
def incidents(status: str = "open", limit: int = 50) -> JSONResponse:
    if status not in {"open", "resolved", "all"}:
        return _secured_json(
            {"status": "invalid_status", "message": "Choose open, resolved, or all incidents."},
            status_code=422,
        )
    if limit < 1 or limit > 100:
        return _secured_json(
            {"status": "invalid_limit", "message": "Choose a limit from 1 to 100."},
            status_code=422,
        )
    repository = _repository(required=True)
    assert repository is not None
    return _secured_json(repository.incidents(status=status, limit=limit))


@app.get("/internal/notification-settings", include_in_schema=False)
def notification_settings() -> JSONResponse:
    repository = _repository(required=True)
    assert repository is not None
    return _secured_json(_notification_settings_payload(repository))


def _frigate_target_error(exc: FrigateApiError) -> JSONResponse:
    messages = {
        "import_restore_required": "Restore this camera's original connection using Import from Frigate before removing its CamAdmiral binding. Restoration requires an explicitly confirmed Frigate restart.",
        "invalid_target_url": "Enter an HTTP or HTTPS Frigate API URL without embedded credentials, a query, or a fragment.",
        "target_unavailable": "CamAdmiral could not reach Frigate at that URL.",
        "authorization_required": "Frigate requires authorization on that endpoint.",
        "capability_unavailable": "This Frigate endpoint does not provide the required camera configuration API.",
        "invalid_response": "Frigate returned an unexpected response.",
        "request_rejected": "Frigate rejected the configuration update.",
        "runtime_stream_rejected": "Frigate could not remove a stale stream.",
        "configuration_rejected": "Frigate rejected the configuration update.",
        "verification_failed": "Frigate did not apply the complete synchronization.",
    }
    status_code = 422 if exc.code in {"invalid_target_url", "capability_unavailable"} else 503
    message = messages.get(exc.code, "Frigate connection failed.")
    if exc.upstream_detail:
        message = f"{message} Frigate response: {exc.upstream_detail}"
    payload = {
        "status": exc.code,
        "message": message,
    }
    if exc.stage is not None:
        payload["stage"] = exc.stage
    if exc.resource is not None:
        payload["resource"] = exc.resource
    return _secured_json(payload, status_code=status_code)


def _check_frigate_target(target: FrigateTarget) -> None:
    FrigateClient(target).capabilities()


def _stored_frigate_target(repository: CameraRepository, target_id: str) -> tuple[dict[str, object], FrigateTarget]:
    current = repository.frigate_target(target_id)
    if current is None:
        raise HTTPException(status_code=404, detail="Frigate target not found")
    target = FrigateTarget(target_id, str(current["name"]), str(current["api_url"]))
    return current, target


_frigate_discovery_lock = threading.Lock()


@app.get("/internal/frigate-targets/{target_id}/import", include_in_schema=False)
def preview_frigate_import(target_id: str) -> JSONResponse:
    from .frigate_import import preview, public_job
    repository = _repository(required=True)
    assert repository is not None
    _current, target = _stored_frigate_target(repository, target_id)
    try:
        with FRIGATE_LOCK:
            return _secured_json(public_job(preview(repository, target)))
    except FrigateApiError as exc:
        return _secured_json({"status": exc.code}, status_code=503)


@app.get("/internal/frigate-targets/{target_id}/import/{job_id}", include_in_schema=False)
def frigate_import_status(target_id: str, job_id: str) -> JSONResponse:
    from .frigate_import import ImportStore, public_job
    repository = _repository(required=True)
    assert repository is not None
    _stored_frigate_target(repository, target_id)
    try:
        return _secured_json(public_job(ImportStore(repository).job(target_id, job_id)))
    except FrigateApiError as exc:
        return _secured_json({"status": exc.code}, status_code=404)


@app.post("/internal/frigate-targets/{target_id}/import/{job_id}", include_in_schema=False)
def apply_frigate_import(target_id: str, job_id: str, request: FrigateImportRequest,
                         x_camadmiral_action: str | None = Header(default=None)) -> JSONResponse:
    from .frigate_import import ImportStore, execute, public_job, start_job
    if x_camadmiral_action != "import-frigate-cameras":
        raise HTTPException(status_code=400, detail="Missing import action header")
    if not request.allow_restart:
        return _secured_json({"status": "restart_confirmation_required"}, status_code=409)
    repository = _repository(required=True)
    assert repository is not None
    _current, target = _stored_frigate_target(repository, target_id)
    try:
        job = ImportStore(repository).job(target_id, job_id)
    except FrigateApiError as exc:
        return _secured_json({"status": exc.code}, status_code=404)
    if not FRIGATE_LOCK.acquire(blocking=False):
        return _secured_json({"status": "sync_busy"}, status_code=409)

    def worker():
        try:
            execute(repository, target, job_id, request.selected, request.keep_existing,
                    INVENTORY, _reconcile_media)
            from .frigate_import import refresh_imported_mosaics
            refresh_imported_mosaics(repository, target, INVENTORY, request.selected)
        except Exception:
            job["status"] = "error"
            ImportStore(repository).save_job(target_id, job)
        finally:
            FRIGATE_LOCK.release()

    start_job(job, request.selected, request.keep_existing)
    ImportStore(repository).save_job(target_id, job)
    threading.Thread(target=worker, name="frigate-import", daemon=True).start()
    return _secured_json(public_job(job), status_code=202)


@app.post("/internal/frigate-targets/{target_id}/import-rollback", include_in_schema=False)
def rollback_frigate_import(target_id: str, request: FrigateImportRollbackRequest,
                            x_camadmiral_action: str | None = Header(default=None)) -> JSONResponse:
    from .frigate_import import restore
    if x_camadmiral_action != "rollback-frigate-import":
        raise HTTPException(status_code=400, detail="Missing rollback action header")
    if not request.allow_restart:
        return _secured_json({"status": "restart_confirmation_required"}, status_code=409)
    repository = _repository(required=True)
    assert repository is not None
    _current, target = _stored_frigate_target(repository, target_id)
    if not FRIGATE_LOCK.acquire(blocking=False):
        return _secured_json({"status": "sync_busy"}, status_code=409)
    try:
        restore(repository, target, request.camera_key, reconcile_media=_reconcile_media)
    except FrigateApiError as exc:
        return _secured_json({"status": exc.code}, status_code=409)
    finally:
        FRIGATE_LOCK.release()
    return _secured_json({"status": "restored"})


@app.post("/internal/frigate-discovery", include_in_schema=False)
async def find_local_frigates(
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "find-frigate":
        raise HTTPException(status_code=400, detail="Missing Frigate discovery action header")
    repository = _repository(required=True)
    assert repository is not None
    if not _frigate_discovery_lock.acquire(blocking=False):
        return _secured_json({"message": "A Frigate search is already running."}, status_code=409)
    try:
        return _secured_json(await discover_local_frigates(repository.frigate_targets()))
    finally:
        _frigate_discovery_lock.release()


@app.get("/internal/frigate-targets", include_in_schema=False)
def frigate_targets() -> JSONResponse:
    repository = _repository(required=True)
    assert repository is not None
    return _secured_json({"targets": repository.frigate_targets()})


@app.post("/internal/frigate-targets", include_in_schema=False)
def add_frigate_target(
    request: FrigateTargetRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "add-frigate-target":
        raise HTTPException(status_code=400, detail="Missing Frigate target action header")
    repository = _repository(required=True)
    assert repository is not None
    targets = repository.frigate_targets()
    if len(targets) >= 8:
        return _secured_json(
            {"status": "target_limit_reached", "message": "CamAdmiral supports up to eight Frigate instances."},
            status_code=409,
        )
    try:
        api_url = normalize_frigate_api_url(request.api_url)
    except FrigateApiError as exc:
        return _frigate_target_error(exc)
    if any(target["api_url"] == api_url for target in targets):
        return _secured_json(
            {"status": "target_exists", "message": "That Frigate instance is already connected."},
            status_code=409,
        )
    name = request.name.strip()
    if not name:
        return _secured_json(
            {"status": "invalid_name", "message": "Enter a name for this Frigate instance."},
            status_code=422,
        )
    target_id = f"frigate_{hashlib.sha256(api_url.encode('utf-8')).hexdigest()[:16]}"
    target = FrigateTarget(target_id, name, api_url)
    try:
        _check_frigate_target(target)
    except FrigateApiError as exc:
        return _frigate_target_error(exc)
    repository.save_frigate_target(
        target_id,
        target.name,
        api_url,
        audio_mode=request.audio_mode,
    )
    repository.record_frigate_target_check(target_id, status="connected")
    _queue_frigate_reconciliation()
    return _secured_json(
        {"status": "connected", "target": repository.frigate_target(target_id)},
        status_code=201,
    )


@app.put("/internal/frigate-targets/{target_id}", include_in_schema=False)
def update_frigate_target(
    target_id: str,
    request: FrigateTargetUpdateRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "update-frigate-target":
        raise HTTPException(status_code=400, detail="Missing Frigate target action header")
    repository = _repository(required=True)
    assert repository is not None
    current = repository.frigate_target(target_id)
    if current is None:
        raise HTTPException(status_code=404, detail="Frigate target not found")
    try:
        api_url = normalize_frigate_api_url(request.api_url or current["api_url"])
    except FrigateApiError as exc:
        return _frigate_target_error(exc)
    if any(
        target["target_id"] != target_id and target["api_url"] == api_url
        for target in repository.frigate_targets()
    ):
        return _secured_json(
            {"status": "target_exists", "message": "That Frigate instance is already connected."},
            status_code=409,
        )
    name = request.name.strip() if request.name is not None else str(current["name"])
    if not name:
        return _secured_json(
            {"status": "invalid_name", "message": "Enter a name for this Frigate instance."},
            status_code=422,
        )
    should_check = api_url != current["api_url"]
    if should_check:
        try:
            _check_frigate_target(FrigateTarget(target_id, name, api_url))
        except FrigateApiError as exc:
            return _frigate_target_error(exc)
    repository.save_frigate_target(
        target_id,
        name,
        api_url,
        audio_mode=request.audio_mode,
    )
    if should_check:
        repository.record_frigate_target_check(target_id, status="connected")
    _queue_frigate_reconciliation()
    return _secured_json({"status": "updated", "target": repository.frigate_target(target_id)})


@app.post("/internal/frigate-targets/{target_id}/address", include_in_schema=False)
def set_frigate_target_address(
    target_id: str,
    request: FrigateTargetAddressRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "set-frigate-target-address":
        raise HTTPException(status_code=400, detail="Missing Frigate address action header")
    repository = _repository(required=True)
    assert repository is not None
    if repository.frigate_target(target_id) is None:
        raise HTTPException(status_code=404, detail="Frigate target not found")
    repository.set_frigate_target_address_mode(target_id, request.address_mode)
    return _secured_json(
        {
            "status": "updated",
            "address_mode": request.address_mode,
            "target": repository.frigate_target(target_id),
        }
    )


@app.post("/internal/frigate-targets/{target_id}/test", include_in_schema=False)
def test_frigate_target(
    target_id: str,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "test-frigate-target":
        raise HTTPException(status_code=400, detail="Missing Frigate test action header")
    repository = _repository(required=True)
    assert repository is not None
    current = repository.frigate_target(target_id)
    if current is None:
        raise HTTPException(status_code=404, detail="Frigate target not found")
    target = FrigateTarget(target_id, str(current["name"]), str(current["api_url"]))
    try:
        restart_required = bool(current.get("restart_recommended")) and frigate_restart_required(
            repository,
            target,
        )
        if not current.get("restart_recommended"):
            _check_frigate_target(target)
    except FrigateApiError as exc:
        repository.record_frigate_target_check(target_id, status="error", error_code=exc.code)
        return _frigate_target_error(exc)
    repository.record_frigate_target_check(
        target_id,
        status="connected",
        restart_recommended=restart_required,
    )
    return _secured_json({"status": "connected", "target": repository.frigate_target(target_id)})


@app.get("/internal/frigate-targets/{target_id}/full-sync", include_in_schema=False)
def preview_full_sync(target_id: str) -> JSONResponse:
    repository = _repository(required=True)
    assert repository is not None
    _current, target = _stored_frigate_target(repository, target_id)
    try:
        preview = preview_frigate_full_sync(repository, target)
    except FrigateApiError as exc:
        return _frigate_target_error(exc)
    return _secured_json(
        {
            "status": "ready",
            "managed_cameras": preview["managed_cameras"],
            "stale_cameras": len(preview["stale_cameras"]),
            "stale_streams": len(preview["stale_streams"]),
        }
    )


@app.post("/internal/frigate-targets/{target_id}/full-sync", include_in_schema=False)
def apply_full_sync(
    target_id: str,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "full-sync-frigate-target":
        raise HTTPException(status_code=400, detail="Missing Frigate full sync action header")
    repository = _repository(required=True)
    assert repository is not None
    _current, target = _stored_frigate_target(repository, target_id)
    if not FRIGATE_LOCK.acquire(blocking=False):
        return _secured_json(
            {"status": "sync_busy", "message": "Camera synchronization is already running."},
            status_code=409,
        )
    try:
        result = full_sync_frigate(
            repository,
            target,
            media_host_resolver=lambda mode: media_host_for_mode(INVENTORY, mode),
        )
    except FrigateApiError as exc:
        LOGGER.warning(
            "Frigate full sync failed target=%s code=%s stage=%s resource=%s "
            "upstream_status=%s upstream_detail=%s",
            target_id,
            exc.code,
            exc.stage or "unknown",
            exc.resource or "none",
            exc.upstream_status or "none",
            exc.upstream_detail or "none",
        )
        repository.record_frigate_target_check(target_id, status="error", error_code=exc.code)
        return _frigate_target_error(exc)
    finally:
        FRIGATE_LOCK.release()
    repository.record_frigate_target_check(
        target_id,
        status="connected",
        restart_recommended=bool(result.get("restart_recommended")),
    )
    return _secured_json({"status": "synchronized", **result})


@app.get(
    "/internal/frigate-targets/{target_id}/cameras/{camera_uuid}/config",
    include_in_schema=False,
)
def preview_frigate_camera_config(
    target_id: str,
    camera_uuid: str,
    address_mode: Literal["lan", "localhost"] | None = None,
) -> JSONResponse:
    repository = _repository(required=True)
    assert repository is not None
    current, target = _stored_frigate_target(repository, target_id)
    if repository.camera(camera_uuid) is None:
        raise HTTPException(status_code=404, detail="Camera not found")
    selected_mode = repository.frigate_camera_address_mode(target_id, camera_uuid)
    effective_mode = (
        address_mode
        or (
            str(current["address_mode"])
            if current.get("address_mode") is not None
            else selected_mode or "lan"
        )
    )
    try:
        configuration = frigate_camera_configuration(
            repository,
            target,
            camera_uuid,
            media_host=media_host_for_mode(INVENTORY, effective_mode),
        )
    except FrigateApiError as exc:
        return _frigate_target_error(exc)
    return _secured_json({"status": "ready", **configuration})


@app.post(
    "/internal/frigate-targets/{target_id}/cameras/{camera_uuid}",
    include_in_schema=False,
)
def sync_frigate_camera(
    target_id: str,
    camera_uuid: str,
    x_camadmiral_action: str | None = Header(default=None),
    request: FrigateCameraSyncRequest | None = None,
) -> JSONResponse:
    if x_camadmiral_action != "sync-frigate-camera":
        raise HTTPException(status_code=400, detail="Missing Frigate camera sync action header")
    repository = _repository(required=True)
    assert repository is not None
    current, _target = _stored_frigate_target(repository, target_id)
    if repository.camera(camera_uuid) is None:
        raise HTTPException(status_code=404, detail="Camera not found")
    address_mode = (
        str(current["address_mode"])
        if current.get("address_mode") is not None
        else request.address_mode
        if request is not None
        else repository.frigate_camera_address_mode(target_id, camera_uuid) or "lan"
    )
    if request is not None and (request.detect_width is None) != (request.detect_height is None):
        raise HTTPException(status_code=422, detail="Both detection dimensions are required")
    repository.select_frigate_camera(target_id, camera_uuid, address_mode)
    if request is not None and {"detect_width", "detect_height"} & request.model_fields_set:
        repository.set_frigate_detection_resolution(target_id, camera_uuid, request.detect_width, request.detect_height)
    repository.set_frigate_selection_error(target_id, camera_uuid, None)
    repository.mark_frigate_binding_pending(target_id, camera_uuid)
    queued = _queue_frigate_camera_reconciliation(target_id, camera_uuid)
    return _secured_json(
        {"status": "syncing", "selected": True, "queued": queued},
        status_code=202,
    )


@app.delete(
    "/internal/frigate-targets/{target_id}/cameras/{camera_uuid}",
    include_in_schema=False,
)
def remove_synced_frigate_camera(
    target_id: str,
    camera_uuid: str,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "remove-frigate-camera":
        raise HTTPException(status_code=400, detail="Missing Frigate camera removal action header")
    repository = _repository(required=True)
    assert repository is not None
    _current, target = _stored_frigate_target(repository, target_id)
    if repository.camera(camera_uuid) is None:
        raise HTTPException(status_code=404, detail="Camera not found")
    if camera_uuid not in repository.selected_frigate_camera_uuids(target_id):
        return _secured_json(
            {"status": "not_synced", "message": "This camera is not synced to that Frigate instance."},
            status_code=409,
        )
    if not FRIGATE_LOCK.acquire(blocking=False):
        return _secured_json(
            {"status": "sync_busy", "message": "Camera synchronization is already running."},
            status_code=409,
        )
    try:
        result = remove_frigate_camera(repository, target, camera_uuid)
    except FrigateApiError as exc:
        repository.record_frigate_target_check(target_id, status="error", error_code=exc.code)
        return _frigate_target_error(exc)
    finally:
        FRIGATE_LOCK.release()
    repository.record_frigate_target_check(
        target_id,
        status="connected",
        restart_recommended=bool(result.get("restart_recommended")),
    )
    return _secured_json({"status": "removed", "selected": False, **result})


@app.delete("/internal/frigate-targets/{target_id}", include_in_schema=False)
def remove_frigate_target(
    target_id: str,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "remove-frigate-target":
        raise HTTPException(status_code=400, detail="Missing Frigate removal action header")
    repository = _repository(required=True)
    assert repository is not None
    if not FRIGATE_LOCK.acquire(blocking=False):
        return _secured_json({"status": "sync_busy"}, status_code=409)
    try:
        from .frigate_import import ImportStore
        if any(row.get('handoff') and row.get('state') != 'active'
               for row in ImportStore(repository).links(target_id).values()):
            return _secured_json({"status": "restoration_required", "message": "Restore the unfinished camera handoff before removing this integration."}, status_code=409)
        if not repository.remove_frigate_target(target_id):
            raise HTTPException(status_code=404, detail="Frigate target not found")
    finally:
        FRIGATE_LOCK.release()
    return _secured_json(
        {
            "status": "removed",
            "message": "Frigate integration removed. Existing Frigate cameras were left unchanged.",
        }
    )


@app.post("/internal/notification-settings", include_in_schema=False)
def update_notification_settings(
    request: NotificationSettingsRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "update-notification-settings":
        raise HTTPException(status_code=400, detail="Missing notification settings action header")
    repository = _repository(required=True)
    assert repository is not None
    credentials = repository.notification_credentials()
    token = request.telegram_bot_token.strip() if request.telegram_bot_token else None
    if token is None and (credentials is None or not credentials.get("bot_token")):
        return _secured_json(
            {"status": "bot_token_required", "message": "Paste a Telegram bot token first."},
            status_code=422,
        )

    bot_id = None
    bot_username = None
    if token is not None:
        client = TelegramClient(token)
        try:
            identity = client.identity()
            webhook = client.webhook()
        except TelegramError as exc:
            message = (
                "Telegram did not accept that bot token. Copy it again from BotFather."
                if exc.code == "invalid_bot_token"
                else "Telegram is unavailable. Try again shortly."
            )
            return _secured_json({"status": exc.code, "message": message}, status_code=422 if exc.retry_after_seconds is None else 503)
        if webhook.get("url"):
            return _secured_json(
                {
                    "status": "bot_has_webhook",
                    "message": "This bot is connected to another application. Create a dedicated CamAdmiral bot.",
                },
                status_code=409,
            )
        bot_id = str(identity["id"])
        bot_username = str(identity["username"])

    disconnected = token is not None or not credentials or not credentials.get("chat_id")
    pairing_token = secrets.token_urlsafe(24) if disconnected else None
    pairing_expires_at = (
        (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
        if disconnected
        else None
    )
    repository.save_telegram_settings(
        enabled=True,
        bot_token=token,
        bot_id=bot_id,
        bot_username=bot_username,
        pairing_token=pairing_token,
        pairing_expires_at=pairing_expires_at,
    )
    return _secured_json(_notification_settings_payload(repository))


@app.post("/internal/notification-settings/test", include_in_schema=False)
def test_notification_settings(
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "test-notification-settings":
        raise HTTPException(status_code=400, detail="Missing notification test action header")
    repository = _repository(required=True)
    assert repository is not None
    credentials = repository.notification_credentials()
    if not credentials or not credentials.get("bot_token") or not credentials.get("chat_id"):
        return _secured_json(
            {"status": "telegram_not_connected", "message": "Connect a Telegram chat first."},
            status_code=409,
        )
    item = repository.enqueue_test_notification()
    try:
        _deliver_notification(repository, credentials, item)
    except TelegramError as exc:
        return _secured_json(
            {"status": exc.code, "message": "Telegram could not deliver the test notification."},
            status_code=503,
        )
    return _secured_json(
        {"status": "sent", "message": "Test notification sent.", "settings": _notification_settings_payload(repository)}
    )


@app.post("/internal/cameras/{camera_uuid}/update", include_in_schema=False)
def update_camera(
    camera_uuid: str,
    request: CameraUpdateRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "update-camera":
        raise HTTPException(status_code=400, detail="Missing camera update action header")
    display_name = request.display_name.strip()
    if not display_name:
        return _secured_json(
            {"status": "invalid_name", "message": "Enter a camera name."},
            status_code=422,
        )
    repository = _repository(required=True)
    assert repository is not None
    if not repository.update_camera_name(camera_uuid, display_name):
        raise HTTPException(status_code=404, detail="Adopted camera not found")
    _queue_frigate_reconciliation()
    return _secured_json(
        {"status": "updated", "camera": _camera_adoption(repository, camera_uuid)}
    )


@app.post("/internal/cameras/{camera_uuid}/enabled", include_in_schema=False)
def set_camera_enabled(
    camera_uuid: str,
    request: CameraEnabledRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "set-camera-enabled":
        raise HTTPException(status_code=400, detail="Missing camera state action header")
    repository = _repository(required=True)
    assert repository is not None
    camera = repository.camera(camera_uuid)
    if camera is None:
        raise HTTPException(status_code=404, detail="Adopted camera not found")
    if bool(camera["enabled"]) == request.enabled:
        return _secured_json(
            {
                "status": "enabled" if request.enabled else "disabled",
                "camera": _camera_adoption(repository, camera_uuid),
            }
        )
    if request.enabled:
        valid, message = _validate_saved_camera_sources(repository, camera_uuid)
        if not valid:
            return _secured_json(
                {"status": "camera_unavailable", "message": message},
                status_code=409,
            )
    repository.set_camera_enabled(camera_uuid, request.enabled)
    if not _reconcile_media():
        if request.enabled:
            repository.set_camera_enabled(camera_uuid, False)
            _reconcile_media()
        return _secured_json(
            {
                "status": "media_update_failed",
                "message": "Camera state was saved, but the media service could not apply it.",
                "camera": _camera_adoption(repository, camera_uuid),
            },
            status_code=503,
        )
    _reconcile_frigate()
    return _secured_json(
        {
            "status": "enabled" if request.enabled else "disabled",
            "camera": _camera_adoption(repository, camera_uuid),
        }
    )


@app.post("/internal/cameras/{camera_uuid}/notifications", include_in_schema=False)
def set_camera_notifications(
    camera_uuid: str,
    request: CameraNotificationsRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "set-camera-notifications":
        raise HTTPException(status_code=400, detail="Missing camera notifications action header")
    repository = _repository(required=True)
    assert repository is not None
    if not repository.set_camera_notifications_silenced(camera_uuid, request.silenced):
        raise HTTPException(status_code=404, detail="Adopted camera not found")
    return _secured_json(
        {
            "status": "silenced" if request.silenced else "unsilenced",
            "camera": _camera_adoption(repository, camera_uuid),
        }
    )


@app.delete("/internal/cameras/{camera_uuid}", include_in_schema=False)
def unadopt_camera(
    camera_uuid: str,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "unadopt-camera":
        raise HTTPException(status_code=400, detail="Missing camera unadopt action header")
    repository = _repository(required=True)
    assert repository is not None
    camera = repository.camera(camera_uuid)
    if camera is None:
        raise HTTPException(status_code=404, detail="Adopted camera not found")
    candidate_uuid = str(camera.get("candidate_uuid") or "")
    candidate_was_online = bool(
        candidate_uuid and _candidate_is_currently_online(candidate_uuid)
    )
    targets = [
        target
        for target in load_frigate_targets(repository)
        if camera_uuid in repository.selected_frigate_camera_uuids(target.target_id)
    ]
    if not FRIGATE_LOCK.acquire(blocking=False):
        return _secured_json(
            {"status": "sync_busy", "message": "Camera synchronization is already running."},
            status_code=409,
        )
    restart_recommended = False
    try:
        from .frigate_import import ImportStore
        store = ImportStore(repository)
        if any(row.get('camera_uuid') == camera_uuid or row.get('candidate_id') == candidate_uuid
               for target in load_frigate_targets(repository)
               for row in store.links(target.target_id).values()):
            return _secured_json({"status": "import_restore_required", "message": "Restore the original Frigate connection before removing this camera."}, status_code=409)
        for target in targets:
            try:
                result = remove_frigate_camera(repository, target, camera_uuid)
            except FrigateApiError as exc:
                repository.record_frigate_target_check(
                    target.target_id,
                    status="error",
                    error_code=exc.code,
                )
                return _frigate_target_error(exc)
            target_restart = bool(result.get("restart_recommended"))
            restart_recommended = restart_recommended or target_restart
            repository.record_frigate_target_check(
                target.target_id,
                status="connected",
                restart_recommended=target_restart,
            )
        if not repository.unadopt_camera(camera_uuid):
            raise HTTPException(status_code=404, detail="Adopted camera not found")
    finally:
        FRIGATE_LOCK.release()
    _reconcile_media()
    if candidate_was_online:
        _mark_discovery_candidate_online(candidate_uuid)
    return _secured_json(
        {
            "status": "unadopted",
            "camera_uuid": camera_uuid,
            "restart_recommended": restart_recommended,
        }
    )


@app.post("/internal/cameras/{camera_uuid}/stream-address", include_in_schema=False)
def set_camera_stream_address(
    camera_uuid: str,
    request: CameraStreamAddressRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "set-camera-stream-address":
        raise HTTPException(status_code=400, detail="Missing camera stream address action header")
    repository = _repository(required=True)
    assert repository is not None
    if not repository.set_camera_stream_address_mode(camera_uuid, request.address_mode):
        raise HTTPException(status_code=404, detail="Adopted camera not found")
    return _secured_json(
        {
            "status": "updated",
            "address_mode": request.address_mode,
        }
    )


@app.post("/internal/cameras/{camera_uuid}/streams/{stream_uuid}/source-access", include_in_schema=False)
def camera_source_access(
    camera_uuid: str,
    stream_uuid: str,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "reveal-camera-source":
        raise HTTPException(status_code=400, detail="Missing camera source action header")
    repository = _repository(required=True)
    assert repository is not None
    sources = repository.managed_stream_sources(camera_uuid=camera_uuid, include_disabled=True)
    source = next((item for item in sources if item["stream_uuid"] == stream_uuid), None)
    if source is None:
        raise HTTPException(status_code=404, detail="Camera stream not found")
    return _secured_json({"uri": authenticated_rtsp_uri(
        source["uri"], source["username"], source["password"]
    )})


@app.post("/internal/cameras/{camera_uuid}/stream-settings", include_in_schema=False)
def set_camera_stream_settings(
    camera_uuid: str,
    request: CameraStreamSettingsRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "set-camera-stream-settings":
        raise HTTPException(status_code=400, detail="Missing stream settings action header")
    repository = _repository(required=True)
    assert repository is not None
    if repository.camera(camera_uuid) is None:
        raise HTTPException(status_code=404, detail="Adopted camera not found")
    with MEDIA_LOCK:
        try:
            repository.set_stream_settings(camera_uuid, request.enabled, request.roles)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        try:
            sources = repository.managed_stream_sources()
            revision, _ = repository.record_desired_media_revision(sources)
            # DELETE also removes persisted config. The subsequent shared restart
            # closes orphaned consumers still attached to removed stream objects.
            reconcile_streams(sources)
            replace_streams(sources)
            repository.complete_media_revision(revision, "applied")
            repository.enqueue_relay_restart_notification(reason="stream_settings_changed", camera_count=0)
        except Exception as exc:
            raise HTTPException(status_code=503, detail=(
                "Settings saved, but media relay update failed. Save again to retry."
            )) from exc
    _queue_frigate_reconciliation()
    return _secured_json({"status": "updated"})


@app.post("/internal/cameras/{camera_uuid}/credentials", include_in_schema=False)
def update_camera_credentials(
    camera_uuid: str,
    request: CameraCredentialRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "update-camera-credentials":
        raise HTTPException(status_code=400, detail="Missing credential update action header")
    repository = _repository(required=True)
    assert repository is not None
    camera = repository.camera(camera_uuid)
    if camera is None:
        raise HTTPException(status_code=404, detail="Adopted camera not found")
    username = request.username.strip()
    valid, status, message = _validate_replacement_credentials(
        repository,
        camera_uuid,
        username,
        request.password,
    )
    if not valid:
        code = 401 if status == "credentials_required" else 409
        return _secured_json({"status": status, "message": message}, status_code=code)
    repository.replace_camera_credentials(camera_uuid, username, request.password)
    if bool(camera["enabled"]) and not _reconcile_media():
        return _secured_json(
            {
                "status": "media_update_failed",
                "message": "Credentials were saved, but the media service could not reconnect.",
                "camera": _camera_adoption(repository, camera_uuid),
            },
            status_code=503,
        )
    return _secured_json(
        {
            "status": "credentials_updated",
            "camera": _camera_adoption(repository, camera_uuid),
        }
    )


@app.get("/settings/integrations", include_in_schema=False)
@app.get("/settings/notifications", include_in_schema=False)
@app.get("/settings", include_in_schema=False)
@app.get("/incidents", include_in_schema=False)
@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(
        INDEX,
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": (
                "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "script-src 'self' 'unsafe-inline'; connect-src 'self'; "
                "img-src 'self' data: blob:; media-src 'self' blob:; frame-ancestors 'none'"
            ),
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        },
    )


@app.get("/app-icon.png", include_in_schema=False)
@app.get("/favicon.ico", include_in_schema=False)
def app_icon() -> FileResponse:
    return FileResponse(
        ICON,
        media_type="image/png",
        headers={"Cache-Control": "public, max-age=86400"},
    )


@app.get("/internal/status", include_in_schema=False)
def internal_status() -> JSONResponse:
    return _secured_json(snapshot())


@app.post("/internal/media/access", include_in_schema=False)
def media_access(
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "reveal-media-access":
        raise HTTPException(status_code=400, detail="Missing media access action header")
    try:
        repository = _repository(required=True)
    except SecretConfigurationError:
        return _secured_json(
            {"status": "not_configured", "message": "Media access is not configured."},
            status_code=503,
        )
    assert repository is not None
    try:
        lan_host = media_host_for_mode(INVENTORY, "lan")
    except FrigateApiError:
        lan_host = None
    return _secured_json(
        {
            "status": "ok",
            "username": "camadmiral",
            "password": repository.rtsp_access_password(),
            "port": 18554,
            "lan_host": lan_host,
        }
    )


def _snapshot_response(
    content: bytes = b"",
    *,
    status_code: int = 200,
    captured_at: float | None = None,
) -> Response:
    headers = {
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
    }
    if captured_at is not None:
        headers["X-CamAdmiral-Captured-At"] = datetime.fromtimestamp(
            captured_at,
            timezone.utc,
        ).isoformat()
    return Response(
        content=content,
        status_code=status_code,
        media_type="image/jpeg" if status_code == 200 else None,
        headers=headers,
    )


@app.get("/internal/cameras/{camera_uuid}/snapshot.jpg", include_in_schema=False)
def camera_snapshot(camera_uuid: str) -> Response:
    try:
        repository = _repository(required=True)
    except SecretConfigurationError:
        return _snapshot_response(status_code=503)
    assert repository is not None
    stream = repository.preview_stream_for_camera(camera_uuid)
    if stream is None:
        return _snapshot_response(status_code=404)
    try:
        frame = RELAY_HEALTH_MONITOR.cache_frame(
            camera_uuid,
            snapshot_frame(stream["stream_key"], rtsp_password=repository.rtsp_access_password()),
        )
        return _snapshot_response(frame.content, captured_at=frame.captured_at)
    except SnapshotError:
        return _snapshot_response(status_code=503)


@app.get("/internal/cameras/{camera_uuid}/thumbnail.jpg", include_in_schema=False)
def camera_thumbnail(camera_uuid: str) -> Response:
    frame = RELAY_HEALTH_MONITOR.cached_frame(camera_uuid)
    if frame is None:
        return _snapshot_response(status_code=404)
    return _snapshot_response(frame.content, captured_at=frame.captured_at)


class _PtzUnavailable(Exception):
    def __init__(self, status_code: int, status: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.status = status
        self.message = message


PTZ_MOVE_TIMEOUT_SECONDS = 2.0
"""Camera-side ContinuousMove timeout: the camera auto-stops this long after
a move even if our Stop call is lost. The UI renews the move well inside
this window while a direction button is held, so motion stays continuous."""


def _ptz_stream_confirms_address(candidate: dict, streams: list[dict]) -> bool:
    """Allow ONVIF revalidation during a discovery outage, never on a cached IP alone."""
    address = str(candidate.get("ip") or "")
    _, mac = physical_identity(candidate)
    if not address or not mac or read_arp_table().get(address) != mac:
        return False
    now = datetime.now(timezone.utc)
    for stream in streams:
        if not stream.get("enabled") or stream.get("probe_status") != "ready":
            continue
        try:
            host = urllib.parse.urlsplit(str(stream.get("uri") or "")).hostname
            ready = datetime.fromisoformat(str(stream.get("last_ready_at")))
        except ValueError:
            continue
        if host == address and ready.tzinfo and 0 <= (now - ready).total_seconds() <= 120:
            return True
    return False


def _resolve_ptz_target(camera_uuid: str, stream_uuid: str | None = None) -> tuple[str, str, str | None, str | None]:
    """Resolve an adopted camera to (ptz_service_url, profile_token, username, password).

    Raises _PtzUnavailable (mapped to a JSON error response) when the camera is not
    adopted, offline, has no stream profile on file, or does not advertise PTZ.
    """
    repository = _repository(required=True)
    assert repository is not None
    camera = repository.camera(camera_uuid)
    if camera is None:
        raise _PtzUnavailable(404, "not_found", "Adopted camera not found")
    adoption = repository.adoption_for_candidate(str(camera["candidate_uuid"]))
    if not adoption or not adoption["streams"]:
        raise _PtzUnavailable(422, "no_profiles", "Camera has no ONVIF stream profile on file")
    preview = repository.preview_stream_for_camera(camera_uuid, stream_uuid)
    stream = next((item for item in adoption["streams"]
                   if preview and item["stream_uuid"] == preview["stream_uuid"]), None)
    if stream is None:
        raise _PtzUnavailable(422, "no_profiles", "No matching live stream")
    # Imported and manual streams have local tokens, not ONVIF profile IDs.
    native = stream.get("source_kind", "onvif") == "onvif"
    stored_profile_token = str(stream["profile_token"]) if native else None
    candidate = _find_candidate(str(camera["candidate_uuid"]))
    if not candidate or candidate.get("identity_conflict") or not (
        candidate.get("status") == "online"
        or (candidate.get("status") == "offline" and _ptz_stream_confirms_address(candidate, adoption["streams"]))
    ):
        raise _PtzUnavailable(409, "offline", "Camera is offline")
    credentials = repository.credentials_for_candidate(str(camera["candidate_uuid"]))
    username, password = credentials if credentials else (None, None)
    candidate_ip = str(candidate.get("ip") or "")
    try:
        device_url = device_service_url(candidate)
        ptz_url = discover_ptz_service(device_url, candidate_ip, username=username, password=password)
        profile_token = select_ptz_profile(
            device_url, candidate_ip, stored_profile_token, username=username, password=password,
            stream_uri=None if native else stream.get("uri"),
        )
    except OnvifInspectionError as exc:
        code = 401 if exc.code == "credentials_required" else 503 if exc.code == "unreachable" else 422
        raise _PtzUnavailable(code, exc.code, exc.message) from exc
    return ptz_url, profile_token, username, password


@app.post("/internal/cameras/{camera_uuid}/ptz/move", include_in_schema=False)
def ptz_move(
    camera_uuid: str,
    request: CameraPtzMoveRequest,
    x_camadmiral_action: str | None = Header(default=None),
    stream_uuid: str | None = None,
) -> JSONResponse:
    if x_camadmiral_action != "ptz-move":
        raise HTTPException(status_code=400, detail="Missing PTZ action header")
    try:
        ptz_url, profile_token, username, password = _resolve_ptz_target(camera_uuid, stream_uuid)
        continuous_move(
            ptz_url,
            profile_token,
            request.pan,
            request.tilt,
            request.zoom,
            move_timeout_seconds=PTZ_MOVE_TIMEOUT_SECONDS,
            username=username,
            password=password,
        )
    except _PtzUnavailable as exc:
        return _secured_json({"status": exc.status, "message": exc.message}, status_code=exc.status_code)
    except OnvifInspectionError as exc:
        return _secured_json({"status": exc.code, "message": exc.message}, status_code=422)
    return _secured_json({"status": "moving"})


@app.post("/internal/cameras/{camera_uuid}/ptz/stop", include_in_schema=False)
def ptz_stop_endpoint(
    camera_uuid: str,
    x_camadmiral_action: str | None = Header(default=None),
    stream_uuid: str | None = None,
) -> JSONResponse:
    if x_camadmiral_action != "ptz-stop":
        raise HTTPException(status_code=400, detail="Missing PTZ action header")
    try:
        ptz_url, profile_token, username, password = _resolve_ptz_target(camera_uuid, stream_uuid)
        ptz_stop(ptz_url, profile_token, username=username, password=password)
    except _PtzUnavailable as exc:
        return _secured_json({"status": exc.status, "message": exc.message}, status_code=exc.status_code)
    except OnvifInspectionError as exc:
        return _secured_json({"status": exc.code, "message": exc.message}, status_code=422)
    return _secured_json({"status": "stopped"})


@app.get("/internal/cameras/{camera_uuid}/ptz/presets", include_in_schema=False)
def ptz_presets(camera_uuid: str, stream_uuid: str | None = None) -> JSONResponse:
    # ptz_available tells the UI whether to show the move/zoom controls at all;
    # a camera can have a working PTZ service but still fail (or simply have
    # no presets) on GetPresets, in which case movement should stay usable.
    try:
        ptz_url, profile_token, username, password = _resolve_ptz_target(camera_uuid, stream_uuid)
    except _PtzUnavailable as exc:
        return _secured_json(
            {"status": exc.status, "message": exc.message, "ptz_available": False},
            status_code=exc.status_code,
        )
    except OnvifInspectionError as exc:
        return _secured_json({"status": exc.code, "message": exc.message, "ptz_available": False}, status_code=422)
    try:
        capabilities = ptz_capabilities(ptz_url, username=username, password=password)
    except OnvifInspectionError:
        capabilities = {}
    try:
        presets = get_presets(ptz_url, profile_token, username=username, password=password)
    except OnvifInspectionError as exc:
        return _secured_json({"status": exc.code, "message": exc.message, "ptz_available": True, "presets": [], **capabilities})
    return _secured_json({"status": "ok", "ptz_available": True, "presets": presets, **capabilities})


@app.post("/internal/cameras/{camera_uuid}/ptz/presets", include_in_schema=False)
def ptz_save_preset(
    camera_uuid: str,
    request: CameraPresetRequest,
    x_camadmiral_action: str | None = Header(default=None),
    stream_uuid: str | None = None,
) -> JSONResponse:
    if x_camadmiral_action != "ptz-save-preset":
        raise HTTPException(status_code=400, detail="Missing PTZ action header")
    try:
        url, profile, username, password = _resolve_ptz_target(camera_uuid, stream_uuid)
        limit = ptz_capabilities(url, username=username, password=password).get("max_presets")
        if not limit:
            return _secured_json({"status": "presets_unavailable"}, status_code=409)
        presets = get_presets(url, profile, username=username, password=password)
        if len(presets) >= limit:
            return _secured_json({"status": "presets_full"}, status_code=409)
        if any(item["name"].strip().casefold() == request.name.casefold() for item in presets):
            return _secured_json({"status": "duplicate_name"}, status_code=409)
        token = create_preset(url, profile, request.name, username=username, password=password)
    except _PtzUnavailable as exc:
        return _secured_json({"status": exc.status, "message": exc.message}, status_code=exc.status_code)
    except OnvifInspectionError as exc:
        return _secured_json({"status": exc.code, "message": exc.message}, status_code=422)
    return _secured_json({"status": "saved", "token": token}, status_code=201)


@app.post("/internal/cameras/{camera_uuid}/ptz/presets/{preset_token}/goto", include_in_schema=False)
def ptz_goto_preset(
    camera_uuid: str,
    preset_token: str,
    x_camadmiral_action: str | None = Header(default=None),
    stream_uuid: str | None = None,
) -> JSONResponse:
    if x_camadmiral_action != "ptz-goto-preset":
        raise HTTPException(status_code=400, detail="Missing PTZ action header")
    try:
        ptz_url, profile_token, username, password = _resolve_ptz_target(camera_uuid, stream_uuid)
        goto_preset(ptz_url, profile_token, preset_token, username=username, password=password)
    except _PtzUnavailable as exc:
        return _secured_json({"status": exc.status, "message": exc.message}, status_code=exc.status_code)
    except OnvifInspectionError as exc:
        return _secured_json({"status": exc.code, "message": exc.message}, status_code=422)
    return _secured_json({"status": "moving"})


def _same_websocket_origin(websocket: WebSocket) -> bool:
    origin = websocket.headers.get("origin")
    host = websocket.headers.get("host")
    if not origin or not host:
        return False
    parsed = urllib.parse.urlsplit(origin)
    return parsed.scheme in {"http", "https"} and parsed.netloc.lower() == host.lower()


def _live_control_message(message: str) -> str:
    if len(message) > 4096:
        raise ValueError("Live control message is too large")
    payload = json.loads(message)
    if not isinstance(payload, dict) or payload.get("type") not in {"mse", "mjpeg"}:
        raise ValueError("Unsupported live control message")
    value = payload.get("value")
    if value is not None and (not isinstance(value, str) or len(value) > 1024):
        raise ValueError("Invalid live control value")
    normalized = {"type": payload["type"]}
    if value is not None:
        normalized["value"] = value
    return json.dumps(normalized, separators=(",", ":"))


@app.websocket("/internal/cameras/{camera_uuid}/live")
async def camera_live(websocket: WebSocket, camera_uuid: str, stream_uuid: str | None = None) -> None:
    client = websocket.client.host if websocket.client else "unknown"
    decision = ADMIN_AUTH.authenticate(client, websocket.headers.get("Authorization"))
    if not decision.allowed:
        await websocket.close(code=4429 if decision.status_code == 429 else 4401)
        return
    if not _same_websocket_origin(websocket):
        await websocket.close(code=4403)
        return
    try:
        repository = _repository(required=True)
    except SecretConfigurationError:
        await websocket.close(code=1013)
        return
    assert repository is not None
    stream = repository.preview_stream_for_camera(camera_uuid, stream_uuid)
    if stream is None:
        await websocket.close(code=4404)
        return

    try:
        async with websocket_connect(
            go2rtc_websocket_url(stream["stream_key"]),
            open_timeout=5,
            close_timeout=2,
            max_size=16 * 1024 * 1024,
            max_queue=16,
        ) as upstream:
            await websocket.accept()

            async def browser_to_relay() -> None:
                while True:
                    message = await websocket.receive()
                    if message["type"] == "websocket.disconnect":
                        return
                    text = message.get("text")
                    if text is None:
                        await websocket.close(code=1003)
                        return
                    try:
                        await upstream.send(_live_control_message(text))
                    except (ValueError, json.JSONDecodeError):
                        await websocket.close(code=1008)
                        return

            async def relay_to_browser() -> None:
                while True:
                    message = await upstream.recv()
                    if isinstance(message, bytes):
                        await websocket.send_bytes(message)
                    else:
                        await websocket.send_text(message)

            tasks = {
                asyncio.create_task(browser_to_relay()),
                asyncio.create_task(relay_to_browser()),
            }
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                exception = task.exception()
                if exception is not None:
                    raise exception
    except (ConnectionClosed, WebSocketDisconnect):
        return
    except Exception:
        try:
            await websocket.close(code=1013)
        except RuntimeError:
            pass


def _read_scan_state() -> dict[str, object]:
    try:
        state = json.loads(SCAN_STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        state = {"status": "starting", "phase": "starting"}
    if state.get("status") not in {"queued", "running"} or state.get("devices"):
        return state
    try:
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        inventory = {}
    return preserve_inventory(state, inventory)


def _candidate_is_currently_online(candidate_uuid: str) -> bool:
    state = _decorate_adoptions(_read_scan_state())
    return any(
        device.get("candidate_uuid") == candidate_uuid
        and device.get("connectivity_status") == "online"
        for device in state.get("devices", [])
    )


def _mark_discovery_candidate_online(candidate_uuid: str) -> None:
    """Keep a just-unadopted reachable candidate online until the next scan."""
    observed_at = datetime.now(timezone.utc).isoformat()
    with SCAN_REQUEST_LOCK:
        for path in (INVENTORY, SCAN_STATE):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError, json.JSONDecodeError):
                continue
            devices = payload.get("devices")
            if not isinstance(devices, list):
                continue
            changed = False
            for device in devices:
                if not isinstance(device, dict):
                    continue
                if device.get("candidate_uuid") != candidate_uuid:
                    continue
                device.update(
                    {
                        "status": "online",
                        "last_seen": observed_at,
                        "missed_scans": 0,
                    }
                )
                changed = True
            if not changed:
                continue
            payload["summary"] = inventory_summary(devices)
            temporary = path.with_name(f"{path.name}.unadopt.tmp")
            try:
                temporary.write_text(json.dumps(payload), encoding="utf-8")
                temporary.replace(path)
            except OSError as exc:
                LOGGER.warning(
                    "Could not preserve candidate connectivity after unadopt: %s",
                    exc,
                )


def _discovery_network_configuration(
    repository: CameraRepository,
) -> dict[str, object]:
    settings_payload = repository.discovery_network_settings()
    try:
        connected = private_lan_interfaces()
    except (OSError, RuntimeError, ValueError):
        connected = []
    connected_by_subnet = {
        str(interface.network): interface
        for interface in connected
    }

    excluded: set[str] = set()
    for value in settings_payload.get("excluded_detected_subnets", []):
        try:
            excluded.add(str(normalize_private_scan_subnet(value)))
        except ValueError:
            continue
    excluded_custom: set[str] = set()
    for value in settings_payload.get("excluded_custom_subnets", []):
        try:
            excluded_custom.add(str(custom_scan_subnet(value)))
        except ValueError:
            continue
    custom: list[str] = []
    for value in settings_payload.get("custom_subnets", []):
        try:
            subnet = str(custom_scan_subnet(value))
        except ValueError:
            continue
        if subnet not in custom:
            custom.append(subnet)

    networks: list[dict[str, object]] = []
    for subnet, interface in connected_by_subnet.items():
        networks.append(
            {
                **interface.as_dict(),
                "cidr": subnet,
                "selected": subnet not in excluded,
                "source": "detected",
                "routable": True,
            }
        )
    for subnet in custom:
        if subnet in connected_by_subnet:
            continue
        network = custom_scan_subnet(subnet)
        row: dict[str, object] = {
            "cidr": subnet,
            "subnet": subnet,
            "hosts": max(0, network.num_addresses - 2),
            "selected": subnet not in excluded_custom,
            "source": "custom",
            "multicast": False,
        }
        try:
            interface = routed_scan_interface(network, interfaces=connected)
        except (OSError, RuntimeError, ValueError):
            row.update(
                {
                    "interface": None,
                    "address": None,
                    "routable": False,
                    "route_error": "No IPv4 route is currently available.",
                }
            )
        else:
            row.update(interface.as_dict())
            row.update(
                {
                    "cidr": subnet,
                    "selected": subnet not in excluded_custom,
                    "routable": True,
                }
            )
        networks.append(row)
    return {
        "networks": networks,
        "max_custom_hosts": MAX_SCAN_HOSTS,
    }


def _selected_discovery_subnets(repository: CameraRepository) -> list[str]:
    configuration = _discovery_network_configuration(repository)
    return [
        str(network["cidr"])
        for network in configuration["networks"]
        if network.get("selected")
    ]


def _find_candidate(candidate_uuid: str) -> dict[str, object] | None:
    try:
        inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError):
        inventory = {'devices': []}
    for candidate in inventory.get("devices", []):
        if candidate.get("candidate_uuid") == candidate_uuid:
            return candidate
    repository = _repository()
    adoption = repository.adoption_for_candidate(candidate_uuid) if repository is not None else None
    if adoption:
        candidates = {str(d.get('candidate_uuid')): d for d in inventory.get('devices', [])}
        candidate = linked_candidate(adoption, candidates, repository.camera_identity_links(), candidate_uuid)
        if candidate:
            return {**candidate, 'candidate_uuid': candidate_uuid}
    return None


@app.post('/internal/cameras/{camera_uuid}/identity', include_in_schema=False)
def link_camera_identity(camera_uuid: str, request: CameraIdentityRequest,
                         x_camadmiral_action: str | None = Header(default=None)) -> JSONResponse:
    if x_camadmiral_action != 'link-camera-identity':
        raise HTTPException(status_code=400, detail='Missing identity-link action header')
    repository = _repository(required=True)
    camera = repository.camera(camera_uuid)
    if camera is None:
        raise HTTPException(status_code=404, detail='Camera not found')
    candidate = discover_identity(request.address, INVENTORY)
    if candidate is None:
        return _secured_json({'status': 'identity_unavailable',
            'message': 'A unique camera identity could not be verified at that address.'}, status_code=409)
    endpoint, mac = physical_identity(candidate)
    review = {'address': candidate['ip'], 'endpoint_reference': endpoint or None, 'mac': mac or None}
    if not request.confirm:
        return _secured_json({'status': 'review', 'identity': review})
    expected = {'mac': request.mac, 'onvif': {'endpoint_reference': request.endpoint_reference}}
    if not any(physical_identity(expected)) or not same_identity(expected, candidate):
        return _secured_json({'status': 'identity_changed',
            'message': 'The device identity changed. Identify the camera again before linking.'}, status_code=409)
    try:
        repository.bind_camera_identity(camera_uuid, candidate)
    except ValueError:
        return _secured_json({'status': 'identity_conflict',
            'message': 'The detected device differs from this camera\'s saved identity.'}, status_code=409)
    # Existing recovery validates all saved RTSP profiles before changing their
    # hosts. Linking metadata alone never declares video or recording healthy.
    def recover_linked():
        try:
            # Confirmation must survive another source update or health probe.
            # Wake downstream recovery after the validated source commit, as in
            # periodic address recovery, rather than waiting for its next poll.
            with MEDIA_LOCK:
                results = recover_inventory_addresses(repository, INVENTORY)
                if any(result.status == "recovered" for result in results):
                    _queue_frigate_reconciliation(wait=True)
        except Exception as exc:
            LOGGER.warning('Identity recovery deferred (%s)', type(exc).__name__)
    threading.Thread(target=recover_linked, name='camera-identity-recovery', daemon=True).start()
    return _secured_json({'status': 'linked', 'identity': review})


def _stored_adoption_inspection(adoption: dict[str, object]) -> dict[str, object]:
    profiles = [
        {
            "token": stream["profile_token"],
            "name": stream["name"],
            "uri": stream["uri"],
            "width": stream["width"],
            "height": stream["height"],
            "encoding": stream["encoding"],
            "fps": stream["fps"],
            "source_kind": stream["source_kind"],
            "catalog_revision": stream.get("catalog_revision"),
            "catalog_rule_id": stream.get("catalog_rule_id"),
        }
        for stream in adoption.get("streams", [])
    ]
    return {
        "status": "adopted",
        "profiles": profiles,
        "adoption": adoption,
        "role_tokens": adoption.get("role_tokens", {}),
    }


def _normalize_rtsp_url(candidate: dict[str, object], value: str) -> str:
    normalized, _, host = _normalize_direct_rtsp_url(value, validate_host=False)
    candidate_ip = str(candidate.get("ip") or "")
    if host.lower() != candidate_ip.lower():
        raise ValueError(f"The stream URL must use the discovered camera address {candidate_ip}.")
    return normalized


def _permitted_direct_ipv4(
    address: ipaddress.IPv4Address,
    interfaces: list[LanInterface],
) -> bool:
    if not any(address in network for network in RFC1918_NETWORKS):
        return False
    if (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
    ):
        return False
    for interface in interfaces:
        if address in {
            interface.address,
            interface.network.network_address,
            interface.network.broadcast_address,
        }:
            return False
    return True


def _resolve_direct_rtsp_hostname(host: str) -> list[ipaddress.IPv4Address]:
    future = DIRECT_RTSP_DNS_RESOLVER.submit(
        socket.getaddrinfo,
        host,
        None,
        socket.AF_INET,
        socket.SOCK_STREAM,
    )
    try:
        answers = future.result(timeout=DIRECT_RTSP_DNS_TIMEOUT)
    except TimeoutError as exc:
        future.cancel()
        raise ValueError("The RTSP hostname did not resolve in time.") from exc
    except OSError as exc:
        raise ValueError("The RTSP hostname could not be resolved.") from exc
    addresses = sorted({ipaddress.IPv4Address(answer[4][0]) for answer in answers})
    if not addresses:
        raise ValueError("The RTSP hostname did not resolve to an IPv4 address.")
    return addresses


def _validate_direct_rtsp_host(host: str) -> None:
    try:
        interfaces = list(private_lan_interfaces())
    except (OSError, RuntimeError, ValueError):
        interfaces = []
    try:
        literal = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError:
        if all(character in "0123456789." for character in host):
            raise ValueError("Enter a valid RTSP hostname or private IPv4 address.")
        if len(host) > 253 or any(
            not DNS_LABEL.fullmatch(label) for label in host.split(".")
        ):
            raise ValueError("Enter a valid ASCII RTSP hostname.")
        addresses = _resolve_direct_rtsp_hostname(host)
        if any(not _permitted_direct_ipv4(address, interfaces) for address in addresses):
            raise ValueError("The RTSP hostname must resolve only to private LAN addresses.")
        return
    if not _permitted_direct_ipv4(literal, interfaces):
        raise ValueError("Only private LAN RTSP addresses can be added.")


def _normalize_direct_rtsp_url(
    value: str,
    *,
    validate_host: bool = True,
) -> tuple[str, tuple[str, str, int, str, str], str]:
    entered = value.strip()
    if not entered:
        raise ValueError("Enter a complete RTSP URL.")
    if "://" not in entered:
        raise ValueError("Enter a complete RTSP URL. To find a camera by IP, use Scan network.")
    if "\\" in entered or any(
        ord(character) < 32 or ord(character) == 127 for character in entered
    ):
        raise ValueError("Enter a valid RTSP URL.")
    try:
        parsed = urllib.parse.urlsplit(entered)
        port = parsed.port or 554
    except ValueError as exc:
        raise ValueError("Enter a valid RTSP URL.") from exc
    if parsed.scheme.lower() != "rtsp" or not parsed.hostname:
        raise ValueError("Stream URLs must start with rtsp:// and include a host.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Enter the username and password in their separate fields.")
    if parsed.fragment:
        raise ValueError("RTSP stream URLs cannot include a fragment.")
    if not 1 <= port <= 65535:
        raise ValueError("Enter a valid RTSP port.")
    host = parsed.hostname.lower()
    if host.endswith("."):
        host = host[:-1]
    try:
        host.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("Enter a valid ASCII RTSP hostname.") from exc
    if not host:
        raise ValueError("Stream URLs must include a host.")
    if validate_host:
        _validate_direct_rtsp_host(host)
    authority = host if parsed.port is None else f"{host}:{port}"
    path = parsed.path or "/"
    normalized = urllib.parse.urlunsplit(("rtsp", authority, path, parsed.query, ""))
    return normalized, ("rtsp", host, port, path, parsed.query), host


def _manual_profile(
    label: str,
    uri: str,
    result: ProbeResult,
    position: int,
    catalog: CatalogCandidate | None = None,
) -> dict[str, object]:
    token = "manual-" + hashlib.sha256(uri.encode("utf-8")).hexdigest()[:20]
    return {
        "token": token,
        "name": label.strip() or f"Stream {position}",
        "uri": uri,
        "width": result.width,
        "height": result.height,
        "encoding": (result.video_codec or "").upper(),
        "fps": result.fps,
        "bitrate_kbps": 0,
        "source_kind": "catalog_rtsp" if catalog else "manual_rtsp",
        "catalog_revision": catalog.catalog_revision if catalog else None,
        "catalog_rule_id": catalog.rule_id if catalog else None,
        "catalog_source_url": catalog.source_url if catalog else None,
    }


def _probe_exact_sources(
    uris: list[str],
    username: str,
    password: str,
) -> list[ProbeResult]:
    with ThreadPoolExecutor(max_workers=max(1, min(4, len(uris)))) as executor:
        futures = [executor.submit(probe_source, uri, username, password) for uri in uris]
        return [future.result() for future in futures]


def _probe_catalog_sources(
    candidates: list[CatalogCandidate],
    username: str,
    password: str,
) -> list[ProbeResult]:
    if not candidates:
        return []
    first = probe_source(candidates[0].uri, username, password)
    if first.status == "auth_failed" or len(candidates) == 1:
        return [first]
    return [first, *_probe_exact_sources(
        [candidate.uri for candidate in candidates[1:]],
        username,
        password,
    )]


@app.post("/internal/cameras/rtsp", include_in_schema=False)
def create_direct_rtsp_camera(
    request: DirectRtspCameraRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "create-direct-rtsp-camera":
        raise HTTPException(status_code=400, detail="Missing direct RTSP camera action header")
    display_name = request.display_name.strip()
    if not display_name:
        return _secured_json(
            {"status": "invalid_name", "message": "Enter a camera name."},
            status_code=422,
        )
    try:
        normalized_sources = [
            _normalize_direct_rtsp_url(source.url)
            for source in request.sources
        ]
    except ValueError as exc:
        return _secured_json(
            {"status": "invalid_source", "message": str(exc)},
            status_code=422,
        )
    keys = [source[1] for source in normalized_sources]
    hosts = {source[2] for source in normalized_sources}
    if len(hosts) != 1:
        return _secured_json(
            {
                "status": "different_hosts",
                "message": "Both streams for one camera must use the same hostname or IP address.",
            },
            status_code=422,
        )
    if len(set(keys)) != len(keys):
        return _secured_json(
            {"status": "duplicate_source", "message": "Each RTSP stream URL must be different."},
            status_code=422,
        )
    uris = [source[0] for source in normalized_sources]
    username = request.username.strip()
    results = _probe_exact_sources(uris, username, request.password)
    rejected = [
        {"position": position, "status": result.status}
        for position, result in enumerate(results, start=1)
        if result.status != "ready"
    ]
    if rejected:
        authentication_failed = any(result.status == "auth_failed" for result in results)
        return _secured_json(
            {
                "status": "credentials_required" if authentication_failed else "media_unavailable",
                "message": (
                    "Incorrect username or password. Check both fields and try again."
                    if authentication_failed
                    else "Video could not be read from every stream. Check the URLs and try again."
                ),
                "sources": rejected,
            },
            status_code=401 if authentication_failed else 422,
        )
    profiles = [
        _manual_profile(source.label, uri, result, position)
        for position, (source, uri, result) in enumerate(
            zip(request.sources, uris, results),
            start=1,
        )
    ]
    roles = select_stream_roles(profiles)
    candidate_uuid = f"direct-rtsp:{uuid.uuid4()}"
    candidate = {
        "candidate_uuid": candidate_uuid,
        "display_name": display_name,
        "ip": normalized_sources[0][2],
    }
    try:
        repository = _repository(required=True)
    except SecretConfigurationError:
        return _secured_json(
            {"status": "not_configured", "message": "Credential storage is not configured."},
            status_code=503,
        )
    assert repository is not None
    try:
        adoption = repository.adopt(
            candidate,
            username,
            request.password,
            profiles,
            roles,
            camera_origin="direct",
            reject_source_keys=set(keys),
        )
    except SourceAlreadyAssignedError as exc:
        return _secured_json(
            {
                "status": "source_already_assigned",
                "message": str(exc),
                "camera_uuid": exc.camera_uuid,
                "camera_name": exc.display_name,
            },
            status_code=409,
        )
    _reconcile_media()
    _queue_frigate_reconciliation()
    adoption = repository.adoption_for_candidate(candidate_uuid) or adoption
    return _secured_json(
        {
            "status": "adopted",
            "profiles": profiles,
            "adoption": adoption,
            "role_tokens": roles,
        },
        status_code=201,
    )


@app.get("/internal/discovery", include_in_schema=False)
def discovery_state() -> JSONResponse:
    return _secured_json(_decorate_adoptions(_read_scan_state()))


@app.get("/internal/discovery/networks", include_in_schema=False)
def discovery_networks() -> JSONResponse:
    repository = _repository(required=True)
    return _secured_json(_discovery_network_configuration(repository))


@app.put("/internal/discovery/networks", include_in_schema=False)
def update_discovery_networks(
    request: DiscoveryNetworksRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "save-discovery-networks":
        raise HTTPException(status_code=400, detail="Missing network settings action header")
    repository = _repository(required=True)
    try:
        connected = private_lan_interfaces()
    except (OSError, RuntimeError, ValueError):
        connected = []
    detected = {str(interface.network) for interface in connected}
    selected: list[str] = []
    try:
        for value in request.selected_subnets:
            subnet = str(normalize_private_scan_subnet(value))
            if subnet not in detected:
                custom_scan_subnet(subnet)
            if subnet not in selected:
                selected.append(subnet)
        custom_values = (
            request.custom_subnets
            if request.custom_subnets is not None
            else [subnet for subnet in selected if subnet not in detected]
        )
        custom: list[str] = []
        for value in custom_values:
            subnet = str(custom_scan_subnet(value))
            if subnet not in detected and subnet not in custom:
                custom.append(subnet)
        for subnet in selected:
            if subnet not in detected and subnet not in custom:
                custom.append(subnet)
    except ValueError as exc:
        return _secured_json(
            {"status": "invalid_subnet", "message": str(exc)},
            status_code=422,
        )

    existing = repository.discovery_network_settings()
    prior_excluded: set[str] = set()
    for value in existing.get("excluded_detected_subnets", []):
        try:
            prior_excluded.add(str(normalize_private_scan_subnet(value)))
        except ValueError:
            continue
    excluded = [
        subnet
        for subnet in prior_excluded
        if subnet not in detected and subnet not in selected
    ]
    excluded.extend(subnet for subnet in detected if subnet not in selected)
    repository.save_discovery_network_settings(
        custom_subnets=custom,
        excluded_detected_subnets=sorted(set(excluded), key=ipaddress.ip_network),
        excluded_custom_subnets=[subnet for subnet in custom if subnet not in selected],
    )
    return _secured_json(_discovery_network_configuration(repository))


@app.post("/internal/discovery/scan", include_in_schema=False)
def start_discovery(
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    global RECOVERY_SCAN_PAUSED_UNTIL
    if x_camadmiral_action != "scan":
        raise HTTPException(status_code=400, detail="Missing scan action header")
    repository = _repository(required=True)
    selected_subnets = _selected_discovery_subnets(repository)
    if not selected_subnets:
        return _secured_json(
            {
                "status": "no_networks",
                "message": "Select and save at least one IPv4 subnet before scanning.",
            },
            status_code=422,
        )
    with SCAN_REQUEST_LOCK:
        state = _read_scan_state()
        if state.get("status") in {"queued", "running"} or SCAN_REQUEST.exists():
            RECOVERY_SCAN_PAUSED_UNTIL = max(
                RECOVERY_SCAN_PAUSED_UNTIL,
                time.monotonic() + MANUAL_SCAN_PRIORITY_WINDOW,
            )
            return _secured_json(_decorate_adoptions(state), status_code=409)
        scan_id = str(uuid.uuid4())
        request = {
            "scan_id": scan_id,
            "subnets": selected_subnets,
            "requested_at": datetime.now(timezone.utc).isoformat(),
            "unix_time": time.time(),
        }
        temporary = SCAN_REQUEST.with_suffix(".tmp")
        temporary.write_text(json.dumps(request), encoding="utf-8")
        temporary.replace(SCAN_REQUEST)
    queued = {"status": "queued", "phase": "queued", **request}
    queued["networks"] = [
        {"subnet": subnet, "status": "queued", "scanners": {}}
        for subnet in selected_subnets
    ]
    if state.get("devices"):
        queued.update(
            {
                "inventory_scan_id": state.get("inventory_scan_id") or state.get("scan_id"),
                "devices": state.get("devices"),
                "summary": state.get("summary"),
                "network": state.get("network"),
                "networks": queued["networks"],
                "duration_ms": state.get("duration_ms"),
                "completed_at": state.get("completed_at"),
                "raw_log": state.get("raw_log", []),
            }
        )
    return _secured_json(_decorate_adoptions(queued), status_code=202)


@app.post("/internal/discovery/address", include_in_schema=False)
def add_discovery_address(
    request: ExplicitAddressRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "scan-address":
        raise HTTPException(status_code=400, detail="Missing address scan action header")
    try:
        address = ipaddress.IPv4Address(request.address.strip())
    except ipaddress.AddressValueError:
        return _secured_json(
            {"status": "invalid_address", "message": "Enter a valid private IPv4 address."},
            status_code=422,
        )
    if not address.is_private:
        return _secured_json(
            {"status": "invalid_address", "message": "Only private LAN addresses can be probed."},
            status_code=422,
        )
    with SCAN_REQUEST_LOCK:
        state = _read_scan_state()
        if state.get("status") in {"queued", "running"} or SCAN_REQUEST.exists():
            return _secured_json(_decorate_adoptions(state), status_code=409)
        scan_id = str(uuid.uuid4())
        payload = {
            "scan_id": scan_id,
            "mode": "address",
            "address": str(address),
            "requested_at": datetime.now(timezone.utc).isoformat(),
            "unix_time": time.time(),
        }
        temporary = SCAN_REQUEST.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload), encoding="utf-8")
        temporary.replace(SCAN_REQUEST)
    queued = {"status": "queued", "phase": "queued", **payload}
    if state.get("devices"):
        queued.update(
            {
                "inventory_scan_id": state.get("inventory_scan_id") or state.get("scan_id"),
                "devices": state.get("devices"),
                "summary": state.get("summary"),
                "network": state.get("network"),
                "raw_log": state.get("raw_log", []),
            }
        )
    return _secured_json(_decorate_adoptions(queued), status_code=202)


@app.post("/internal/discovery/{candidate_uuid}/block", include_in_schema=False)
def block_candidate(
    candidate_uuid: str,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "block-camera":
        raise HTTPException(status_code=400, detail="Missing camera block action header")
    candidate = _find_candidate(candidate_uuid)
    if candidate is None:
        raise HTTPException(status_code=404, detail="Camera candidate not found")
    repository = _repository(required=True)
    assert repository is not None
    if repository.adoption_for_candidate(candidate_uuid) is not None:
        return _secured_json(
            {"status": "adopted", "message": "Unadopt this camera before blocking it."},
            status_code=409,
        )
    try:
        blocked = repository.block_candidate(candidate)
    except ValueError as exc:
        return _secured_json(
            {"status": "unstable_identity", "message": str(exc)},
            status_code=422,
        )
    return _secured_json({"status": "blocked", "device": blocked})


@app.delete("/internal/discovery/blocked/{block_uuid}", include_in_schema=False)
def unblock_candidate(
    block_uuid: str,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "unblock-camera":
        raise HTTPException(status_code=400, detail="Missing camera unblock action header")
    repository = _repository(required=True)
    assert repository is not None
    if not repository.unblock_device(block_uuid):
        raise HTTPException(status_code=404, detail="Blocked device not found")
    return _secured_json({"status": "unblocked"})


@app.post("/internal/discovery/{candidate_uuid}/inspect", include_in_schema=False)
def inspect_candidate(
    candidate_uuid: str,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "inspect":
        raise HTTPException(status_code=400, detail="Missing inspect action header")
    candidate = _find_candidate(candidate_uuid)
    if candidate is None:
        raise HTTPException(status_code=404, detail="Camera candidate not found")
    if candidate.get("status") != "online":
        return _secured_json(
            {"status": "offline", "message": "Camera is offline"},
            status_code=409,
        )
    credentials = None
    repository = _repository()
    if repository is not None:
        credentials = repository.credentials_for_candidate(candidate_uuid)
    try:
        result = inspect_onvif_candidate(candidate, username=credentials[0], password=credentials[1]) if credentials else inspect_onvif_candidate(candidate)
    except OnvifInspectionError as exc:
        if repository is not None:
            adoption = repository.adoption_for_candidate(candidate_uuid)
            if adoption is not None:
                return _secured_json(_stored_adoption_inspection(adoption))
        expected = {"credentials_required", "not_onvif", "no_profiles"}
        code = 200 if exc.code in expected else 503 if exc.code == "unreachable" else 422
        return _secured_json(
            {"status": exc.code, "message": exc.message},
            status_code=code,
        )
    if repository is not None:
        adoption = repository.adoption_for_candidate(candidate_uuid)
        if adoption is not None:
            result["adoption"] = adoption
            result["role_tokens"] = adoption["role_tokens"]
    return _secured_json(result)


@app.post("/internal/discovery/{candidate_uuid}/adopt", include_in_schema=False)
def adopt_candidate(
    candidate_uuid: str,
    request: AdoptionRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "adopt":
        raise HTTPException(status_code=400, detail="Missing adopt action header")
    candidate = _find_candidate(candidate_uuid)
    if candidate is None:
        raise HTTPException(status_code=404, detail="Camera candidate not found")
    if candidate.get("status") != "online":
        return _secured_json({"status": "offline", "message": "Camera is offline"}, status_code=409)
    try:
        repository = _repository(required=True)
    except SecretConfigurationError:
        return _secured_json(
            {"status": "not_configured", "message": "Credential storage is not configured."},
            status_code=503,
        )
    assert repository is not None
    submitted_username = request.username.strip()
    submitted_password = request.password
    submitted_factory_credentials = _factory_credentials(
        submitted_username,
        submitted_password,
    )
    use_factory_credentials = request.allow_factory_credentials
    username = FACTORY_ONVIF_USERNAME if use_factory_credentials else submitted_username
    password = FACTORY_ONVIF_PASSWORD if use_factory_credentials else submitted_password
    try:
        result = inspect_onvif_candidate(
            candidate,
            username=username if username else None,
            password=password if username else None,
        )
    except OnvifInspectionError as exc:
        if (
            exc.code == "credentials_required"
            and not request.allow_factory_credentials
            and not submitted_factory_credentials
        ):
            try:
                inspect_onvif_candidate(
                    candidate,
                    username=FACTORY_ONVIF_USERNAME,
                    password=FACTORY_ONVIF_PASSWORD,
                )
            except OnvifInspectionError:
                pass
            else:
                return _factory_credentials_response()
        code = 401 if exc.code == "credentials_required" else 503 if exc.code == "unreachable" else 422
        return _secured_json({"status": exc.code, "message": exc.message}, status_code=code)
    if submitted_factory_credentials and not request.allow_factory_credentials:
        return _factory_credentials_response()
    roles = select_stream_roles(result["profiles"])
    if not roles:
        return _secured_json(
            {"status": "no_usable_streams", "message": "No usable ONVIF RTSP streams were reported."},
            status_code=422,
        )
    adoption = repository.adopt(candidate, username, password, result["profiles"], roles)
    _reconcile_media()
    _queue_frigate_reconciliation()
    adoption = repository.adoption_for_candidate(candidate_uuid) or adoption
    return _secured_json(
        {
            **result,
            "status": "adopted",
            "adoption": adoption,
            "role_tokens": roles,
        }
    )


@app.post("/internal/discovery/{candidate_uuid}/adopt-rtsp", include_in_schema=False)
def adopt_rtsp_candidate(
    candidate_uuid: str,
    request: RtspAdoptionRequest,
    x_camadmiral_action: str | None = Header(default=None),
) -> JSONResponse:
    if x_camadmiral_action != "adopt-rtsp":
        raise HTTPException(status_code=400, detail="Missing RTSP adoption action header")
    candidate = _find_candidate(candidate_uuid)
    if candidate is None:
        raise HTTPException(status_code=404, detail="Camera candidate not found")
    if candidate.get("status") != "online":
        return _secured_json({"status": "offline", "message": "Camera is offline"}, status_code=409)
    try:
        repository = _repository(required=True)
    except SecretConfigurationError:
        return _secured_json(
            {"status": "not_configured", "message": "Credential storage is not configured."},
            status_code=503,
        )
    assert repository is not None
    username = request.username.strip()
    automatic = not request.sources
    catalog_entries: list[CatalogCandidate] = []
    if automatic:
        try:
            catalog_entries = catalog_candidates(candidate)
        except CatalogError:
            return _secured_json(
                {"status": "catalog_unavailable", "message": "RTSP compatibility catalog is unavailable."},
                status_code=503,
            )
        normalized = [entry.uri for entry in catalog_entries]
        labels = [entry.label for entry in catalog_entries]
        results = _probe_catalog_sources(catalog_entries, username, request.password)
        catalog_entries = catalog_entries[: len(results)]
        normalized = normalized[: len(results)]
        labels = labels[: len(results)]
    else:
        try:
            normalized = [_normalize_rtsp_url(candidate, source.url) for source in request.sources]
        except ValueError as exc:
            return _secured_json({"status": "invalid_source", "message": str(exc)}, status_code=422)
        if len(set(normalized)) != len(normalized):
            return _secured_json(
                {"status": "duplicate_source", "message": "Each RTSP stream URL must be different."},
                status_code=422,
            )
        labels = [source.label for source in request.sources]
        results = _probe_exact_sources(normalized, username, request.password)
    profiles = []
    for position, (label, uri, result) in enumerate(zip(labels, normalized, results), start=1):
        if result.status != "ready":
            continue
        catalog = catalog_entries[position - 1] if automatic else None
        profiles.append(_manual_profile(label, uri, result, position, catalog))
    if automatic:
        deduplicated: dict[tuple[object, ...], dict[str, object]] = {}
        for profile in profiles:
            media_key = (
                profile.get("encoding"),
                profile.get("width"),
                profile.get("height"),
                round(float(profile.get("fps") or 0), 2),
            )
            deduplicated.setdefault(media_key, profile)
        profiles = list(deduplicated.values())
    rejected = [
        {"position": position, "status": result.status}
        for position, result in enumerate(results, start=1)
        if result.status != "ready"
    ]
    if not profiles:
        authentication_failed = any(result.status == "auth_failed" for result in results)
        return _secured_json(
            {
                "status": "credentials_required" if authentication_failed else "media_unavailable",
                "message": (
                    "Incorrect username or password. Check both fields and try again."
                    if authentication_failed
                    else "No compatible stream was found. Enter an exact RTSP URL and try again."
                    if automatic
                    else "No video could be read. Check the stream path and credentials, then try again."
                ),
                "sources": rejected,
            },
            status_code=401 if authentication_failed else 422,
        )
    roles = select_stream_roles(profiles)
    adopted_candidate = dict(candidate)
    adopted_candidate["display_name"] = request.display_name.strip() or candidate.get("display_name") or candidate.get("ip")
    adoption = repository.adopt(
        adopted_candidate,
        username,
        request.password,
        profiles,
        roles,
    )
    _reconcile_media()
    _queue_frigate_reconciliation()
    adoption = repository.adoption_for_candidate(candidate_uuid) or adoption
    return _secured_json(
        {
            "status": "adopted",
            "profiles": profiles,
            "adoption": adoption,
            "role_tokens": roles,
            "rejected_sources": rejected,
            "catalog_revision": next(
                (profile.get("catalog_revision") for profile in profiles if profile.get("catalog_revision")),
                None,
            ),
        }
    )


@app.get("/healthz", include_in_schema=False)
def health() -> JSONResponse:
    state = snapshot()
    code = 200 if state["status"] == "healthy" else 503
    return _secured_json(state, status_code=code)
