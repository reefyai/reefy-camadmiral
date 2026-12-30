"""Explicit Frigate takeover. Credentials and rollback snapshots stay encrypted.

This is an internal UI workflow, not a public integration API. Frigate remains
responsible for recording, history, analytics, and operator camera settings.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import time
import urllib.parse
import uuid

from .crypto import decrypt_password, encrypt_password
from .frigate import FrigateApiError, FrigateClient, live_choices, live_patch, media_host_for_mode
from .media import SnapshotError, probe_source, snapshot_frame, source_connection_revisions, video_sdp_signatures
from .storage import _rtsp_source_key

MAX_CAMERAS = 256
MAX_SOURCES = 8
# A relay restart can reset RTP timing without changing any saved source URL.
RELAY_RUNTIME_REVISION = uuid.uuid4().hex
READER_RESTART_VERIFY_TIMEOUT_SECONDS = 180
READER_RECOVERY_COOLDOWN_SECONDS = 300
READER_RECOVERY_MAX_ATTEMPTS = 2
READER_RECORDING_VERIFY_SECONDS = 30


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class ImportStore:
    def __init__(self, repository):
        self.repository = repository

    def encode(self, value, context):
        return encrypt_password(json.dumps(value), context, self.repository.master_key)

    def decode(self, value, context):
        return json.loads(decrypt_password(value, context, self.repository.master_key))

    def save_job(self, target_id, job):
        with self.repository.connect() as c:
            c.execute('INSERT INTO frigate_import_jobs VALUES (?,?,?,?) ON CONFLICT(job_id) DO UPDATE SET payload=excluded.payload,created_at=excluded.created_at',
                      (job['id'], target_id, self.encode(job, job['id']), str(time.time())))
            old = c.execute('SELECT job_id,payload FROM frigate_import_jobs WHERE target_id=? ORDER BY CAST(created_at AS REAL) DESC LIMIT -1 OFFSET 20', (target_id,)).fetchall()
            for old_id, payload in old:
                previous = self.decode(payload, old_id)
                if previous.get('batch', {}).get('phase') not in (None, 'complete'):
                    continue
                c.execute('DELETE FROM frigate_import_jobs WHERE job_id=? AND target_id=?', (old_id, target_id))
            c.commit()

    def interrupt_jobs(self):
        with self.repository.connect() as c:
            rows = c.execute('SELECT job_id,target_id,payload FROM frigate_import_jobs').fetchall()
        for job_id, target_id, payload in rows:
            job = self.decode(payload, job_id)
            if job['status'] == 'running':
                job['status'] = 'error'
                selected = set(job.get('selected', [r['key'] for r in job['cameras']]))
                for row in job['cameras']:
                    if row['key'] in selected and row.get('status') not in {'applied', 'already_managed'}:
                        row.update(status='error', reason='interrupted_import')
                self.save_job(target_id, job)

    def job(self, target_id, job_id):
        with self.repository.connect() as c:
            row = c.execute('SELECT payload FROM frigate_import_jobs WHERE job_id=? AND target_id=?', (job_id, target_id)).fetchone()
        if row is None:
            raise FrigateApiError('import_not_found')
        return self.decode(row[0], job_id)

    def links(self, target_id):
        with self.repository.connect() as c:
            rows = c.execute('SELECT camera_key,payload FROM frigate_import_links WHERE target_id=?', (target_id,)).fetchall()
            pending = c.execute('SELECT camera_key,payload FROM frigate_import_handoffs WHERE target_id=?', (target_id,)).fetchall()
        return {r[0]: self.decode(r[1], target_id + ':' + r[0]) for r in [*pending, *rows]}

    def save_link(self, target_id, key, value):
        with self.repository.connect() as c:
            if not value.get('camera_uuid'):
                c.execute('INSERT INTO frigate_import_handoffs VALUES (?,?,?) ON CONFLICT(target_id,camera_key) DO UPDATE SET payload=excluded.payload',
                          (target_id, key, self.encode(value, target_id + ':' + key)))
                c.commit()
                return
            c.execute('INSERT INTO frigate_import_links VALUES (?,?,?,?) ON CONFLICT(target_id,camera_key) DO UPDATE SET payload=excluded.payload',
                      (target_id, key, value['camera_uuid'], self.encode(value, target_id + ':' + key)))
            c.execute('DELETE FROM frigate_import_handoffs WHERE target_id=? AND camera_key=?', (target_id, key))
            c.commit()

    def delete_link(self, target_id, key):
        with self.repository.connect() as c:
            c.execute('DELETE FROM frigate_import_links WHERE target_id=? AND camera_key=?', (target_id, key))
            c.execute('DELETE FROM frigate_import_handoffs WHERE target_id=? AND camera_key=?', (target_id, key))
            c.commit()


def resolve_source(value, streams, trail=()):
    if not isinstance(value, str) or len(trail) > MAX_SOURCES:
        raise FrigateApiError('unsupported_source')
    # Preserve FFmpeg conversion arguments on the Frigate side, never import
    # its command as a source that would loop back into Frigate.
    wrapper = ''
    if value.startswith('ffmpeg:'):
        value = value[7:]
        value, separator, options = value.partition('#')
        wrapper = '#' + options if separator else ''
    if '{' in value or '}' in value:
        raise FrigateApiError('unresolved_secret')
    try:
        u = urllib.parse.urlsplit(value)
        if u.hostname in {'localhost', '127.0.0.1', '::1'} and (u.port or 554) == 8554:
            alias = u.path.lstrip('/')
            if alias in trail:
                raise FrigateApiError('relay_cycle')
            sources = streams.get(alias)
            sources = sources if isinstance(sources, list) else [sources]
            if len(sources) != 1:
                raise FrigateApiError('multiple_source_fallbacks')
            resolved = resolve_source(sources[0], streams, (*trail, alias))
            if wrapper and resolved['wrapper']:
                raise FrigateApiError('unsupported_source')
            return {**resolved, 'wrapper': wrapper or resolved['wrapper']}
        if u.scheme not in {'rtsp', 'rtsps'} or not u.hostname or u.fragment:
            raise FrigateApiError('unsupported_source')
        if re.search(r'(?:password|passwd|pwd|token|secret|pass)=', u.path, re.I) or any(
            re.search(r'^(?:password|passwd|pwd|token|secret|pass|auth)$', k, re.I)
            for k, v in urllib.parse.parse_qsl(u.query)
        ):
            raise FrigateApiError('unsupported_secret_query')
        host = '[' + u.hostname + ']' if ':' in u.hostname else u.hostname
        authority = host + (':' + str(u.port) if u.port else '')
        uri = urllib.parse.urlunsplit(u._replace(netloc=authority))
        return {'uri': uri, 'username': urllib.parse.unquote(u.username or ''),
                'password': urllib.parse.unquote(u.password or ''), 'wrapper': wrapper}
    except ValueError as exc:
        raise FrigateApiError('invalid_source') from exc


def inspect_camera(key, saved, effective, streams):
    inputs = effective.get('ffmpeg', {}).get('inputs', [])
    sources = {}
    roles = {}
    for inp in inputs:
        source = resolve_source(inp['path'], streams)
        if source['wrapper']:
            raise FrigateApiError('transcoded_capture_source')
        source_id = digest(_rtsp_source_key(source['uri']))
        sources[source_id] = source
        for role in inp.get('roles', []):
            if role in {'record', 'detect'}:
                roles[role] = source_id
    if not roles:
        raise FrigateApiError('missing_stream_roles')
    # Some configurations only assign detect; the recording role can use it
    # without enabling recording, which remains entirely operator-owned.
    roles.setdefault('record', roles.get('detect'))
    roles.setdefault('detect', roles.get('record'))
    live = {}
    live_aliases = set(effective.get('live', {}).get('streams', {}).values())
    if not live_aliases and key in streams:
        live_aliases.add(key)
    for alias in sorted(live_aliases):
        if alias not in streams:
            continue
        srcs = streams[alias]
        srcs = srcs if isinstance(srcs, list) else [srcs]
        if len(srcs) != 1:
            raise FrigateApiError('multiple_source_fallbacks')
        source = resolve_source(srcs[0], streams)
        source_id = digest(_rtsp_source_key(source['uri']))
        sources.setdefault(source_id, {**source, 'wrapper': ''})
        live[alias] = {'source_id': source_id, 'wrapper': source['wrapper']}
    if len(sources) > MAX_SOURCES:
        raise FrigateApiError('too_many_sources')
    if len({(s['username'], s['password']) for s in sources.values()}) != 1:
        raise FrigateApiError('different_stream_credentials')
    if len({urllib.parse.urlsplit(s['uri']).hostname for s in sources.values()}) != 1:
        raise FrigateApiError('different_stream_hosts')
    return {'sources': sources, 'roles': roles, 'live': live}


def public_job(job):
    # Never return a saved configuration, URI, password, or exception text.
    return {'id': job['id'], 'status': job['status'], 'restart_required': True,
            'selected': job.get('selected', []), 'keep_existing': job.get('keep_existing', []),
            'cameras': [{k: r.get(k) for k in ('key', 'name', 'category', 'reason', 'camera_uuid',
                                              'status', 'enabled', 'can_import', 'can_keep_existing', 'can_restore',
                                              'phase', 'stream_index', 'stream_total', 'configuration_status', 'identity_status')}
                        for r in job['cameras']]}


def start_job(job, selected, keep_existing):
    job.update(status='running', selected=list(selected), keep_existing=list(keep_existing))
    for row in job['cameras']:
        if row['key'] in selected and row.get('status') != 'applied' and row['category'] != 'managed':
            eligible = row['enabled'] and (row['can_import'] or (row['key'] in keep_existing and row.get('can_keep_existing')))
            row.update(status='queued' if eligible else 'pending', phase=None, stream_index=None, stream_total=None)
            if eligible:
                row['reason'] = None
                row['configuration_status'] = None
                row['identity_status'] = None


def match_signature(repository, camera_uuid):
    camera = _camera(repository, camera_uuid)
    sources = repository.managed_stream_sources(include_disabled=True, camera_uuid=camera_uuid)
    return digest({'enabled': camera['enabled'], 'roles': {s['stream_uuid']: s['roles'] for s in camera['streams']}, 'sources': sources})


def _import_source_config(key, effective, paths, saved):
    # The normal configuration response masks embedded video credentials.
    inputs = paths.get('cameras', {}).get(key, {}).get('ffmpeg', {}).get('inputs')
    if inputs is None or inputs == []:
        # A camera saved with restart pending is absent from runtime paths.
        # Its admin-only raw YAML is trusted too; unresolved variables are
        # still rejected by source resolution, never read from masked metadata.
        inputs = saved.get('ffmpeg', {}).get('inputs')
    if not isinstance(inputs, list) or not inputs:
        raise FrigateApiError('unsupported_source')
    return {**effective, 'ffmpeg': {**effective.get('ffmpeg', {}), 'inputs': inputs}}


def _refresh_masked_import_sources(row, client):
    # Failed jobs survive upgrades and the browser reconnects to their old ID.
    # Re-read only known masked credentials after the original config guard.
    if row.get('camera_uuid') or not any(
        source.get('username') and source.get('password') and
        set(source['username']) <= {'*'} and set(source['password']) <= {'*'}
        for source in row.get('sources', {}).values()
    ):
        return
    paths = client.raw_paths()
    actual = client.config().get('cameras', {}).get(row['key'], {})
    resolved = inspect_camera(row['key'], row['original'],
                              _import_source_config(row['key'], actual, paths, row['original']),
                              paths.get('go2rtc', {}).get('streams', {}))
    if (resolved['roles'] != row['roles'] or resolved['live'] != row['live'] or
        set(resolved['sources']) != set(row['sources']) or any(
            any(source.get(field) != row['sources'][sid].get(field) for field in ('uri', 'wrapper'))
            for sid, source in resolved['sources'].items())):
        raise FrigateApiError('camera_changed_refresh_preview')
    row['sources'] = resolved['sources']


def preview(repository, target, client=None):
    client = client or FrigateClient(target)
    raw = client.raw_config()
    effective = client.config()
    paths = client.raw_paths()
    streams = paths.get('go2rtc', {}).get('streams', {})
    links = ImportStore(repository).links(target.target_id)
    sources = repository.managed_stream_sources(include_disabled=True)
    inventory = {c['camera_uuid']: c for c in repository.consumer_inventory()}
    bindings = {}
    with repository.connect() as c:
        for r in c.execute('SELECT camera_uuid,frigate_camera_key FROM frigate_bindings WHERE target_id=?', (target.target_id,)):
            bindings[r[1]] = r[0]
    cameras = raw.get('cameras', {})
    if len(cameras) > MAX_CAMERAS:
        raise FrigateApiError('too_many_cameras')
    job = {'id': str(uuid.uuid4()), 'status': 'preview', 'cameras': [], 'api_url': target.api_url}
    for key, saved in cameras.items():
        actual = effective.get('cameras', {}).get(key, saved)
        row = {'key': key, 'name': actual.get('friendly_name') or key, 'enabled': actual.get('enabled', True),
               'category': 'new', 'status': 'ready', 'can_import': True, 'reason': None,
               'original': saved, 'original_streams': {}, 'camera_uuid': None,
               'onvif': copy.deepcopy(actual.get('onvif', {}))}
        job['cameras'].append(row)
        if key in links or key in bindings:
            row.update(category='managed', can_import=False, can_restore=key in links, camera_uuid=links[key]['camera_uuid'] if key in links else bindings[key])
            if key in links and links[key].get('state') != 'active':
                row.update(category='conflict', reason='incomplete_import_use_retry', can_import=False)
            continue
        try:
            row.update(inspect_camera(key, saved, _import_source_config(key, actual, paths, saved), streams))
            row['original_streams'] = {alias: raw.get('go2rtc', {}).get('streams', {}).get(alias)
                                       for alias in row['live']}
            # A live alias shared with another camera cannot be reassigned
            # without also affecting an unselected camera.
            if any(alias in other.get('live', {}).get('streams', {}).values()
                   for name, other in effective.get('cameras', {}).items() if name != key
                   for alias in row['live']):
                raise FrigateApiError('shared_live_alias')
            matches = {}
            for sid, src in row['sources'].items():
                matches[sid] = [s for s in sources if _rtsp_source_key(s['uri']) == _rtsp_source_key(src['uri'])]
            candidates = {s['camera_uuid'] for m in matches.values() for s in m}
            if candidates:
                if len(candidates) != 1 or any(len(m) != 1 for m in matches.values()):
                    raise FrigateApiError('ambiguous_source_match')
                cid = candidates.pop()
                if cid in bindings.values() or any(l['camera_uuid'] == cid for l in links.values()):
                    raise FrigateApiError('camera_already_linked')
                row.update(category='existing', camera_uuid=cid, match_signature=match_signature(repository, cid),
                           stream_map={sid: m[0]['stream_uuid'] for sid, m in matches.items()})
                camera = inventory[cid]
                expected_roles = {role: row['stream_map'][sid] for role, sid in row['roles'].items()}
                current_roles = {role: s['stream_uuid'] for s in camera['streams'] for role in s['roles']}
                credential_conflict = any((s['username'], s['password']) != (row['sources'][sid]['username'], row['sources'][sid]['password'])
                                          for sid, m in matches.items() for s in m)
                if credential_conflict or expected_roles != current_roles or not camera['enabled']:
                    row.update(category='conflict', reason='existing_settings_differ', can_import=False,
                               can_keep_existing=bool(camera['enabled']))
            if not row['enabled']:
                row.update(status='pending', reason='disabled_camera', can_import=False)
        except (FrigateApiError, ValueError, KeyError) as exc:
            row.update(category='conflict', can_import=False,
                       reason=exc.code if isinstance(exc, FrigateApiError) else 'unsupported_source')
    ImportStore(repository).save_job(target.target_id, job)
    return job


def _camera(repository, cid):
    return next(c for c in repository.consumer_inventory() if c['camera_uuid'] == cid)


def _role_streams(camera):
    return {role: s for s in camera['streams'] for role in s['roles']}


def relay_url(repository, host, stream, audio_mode='preserve'):
    authority = '[' + host + ']' if ':' in host else host
    password = urllib.parse.quote(repository.rtsp_access_password(), safe='')
    if audio_mode not in {'preserve', 'video_only'}:
        raise ValueError('Frigate audio mode is invalid')
    selector = '?video' if audio_mode == 'video_only' else ''
    return f"rtsp://camadmiral:{password}@{authority}:18554/{stream['stream_key']}{selector}"


def _profile(src, result, sid):
    return {'token': 'import-' + sid[:24], 'name': 'Imported stream', 'uri': src['uri'],
            'width': result.width or 0, 'height': result.height or 0, 'fps': result.fps or 0,
            'encoding': result.video_codec, 'bitrate_kbps': 0, 'source_kind': 'manual_rtsp'}


def _target_host(repository, target, inventory):
    saved = repository.frigate_target(target.target_id)
    return media_host_for_mode(inventory, (saved or {}).get('address_mode') or 'lan')


def _live_source(url, wrapper, audio_mode):
    # Conversion wrappers can explicitly request audio even after filtering SDP.
    # Keep video conversion options and the original encrypted rollback source.
    if audio_mode == 'video_only':
        wrapper = ''.join('#' + option for option in wrapper.split('#') if option and not option.startswith('audio='))
    return 'ffmpeg:' + url + wrapper if wrapper else url


def _discover_mosaic(repository, row, inventory, identities):
    from . import camera_identity, media, onvif_client
    from .roles import low_profiles

    cid = row['camera_uuid']
    identity = identities.get(cid)
    if not identity or not identity.get('onvif') or any(
            other != cid and camera_identity.same_identity(identity, peer) for other, peer in identities.items()):
        return 'identity_unavailable'
    with repository.connect() as db:
        camera = db.execute('SELECT enabled,stream_settings_custom FROM cameras WHERE camera_uuid=?', (cid,)).fetchone()
    if not camera or not camera['enabled'] or camera['stream_settings_custom']:
        return 'manual_or_disabled'
    sources = repository.managed_stream_sources(camera_uuid=cid, include_disabled=True)
    if len(sources) != 1 or sources[0]['stream_uuid'] not in row['stream_map'].values():
        return 'already_configured'
    original = sources[0]
    stream = next(iter(_camera(repository, cid)['streams']), None)
    if not stream or set(stream['roles']) != {'detect', 'record'}:
        return 'manual_or_disabled'
    pixels = (stream['probed_width'] or stream['width']) * (stream['probed_height'] or stream['height'])
    host = urllib.parse.urlsplit(original['uri']).hostname
    # Never send saved credentials to a new occupant of a recycled address.
    candidate = camera_identity.discover_identity(host, inventory)
    if (not candidate or candidate.get('ip') != host or not candidate.get('onvif')
            or not camera_identity.same_identity(identity, candidate)):
        return 'identity_changed'
    user, password = original['username'], original['password']
    inspection = onvif_client.inspect_onvif_candidate(
        candidate, username=user or None, password=password or None, require_single_source=True)
    for profile in low_profiles(inspection['profiles']):
        uri = profile['uri']
        parsed = urllib.parse.urlsplit(uri)
        if (parsed.scheme != 'rtsp' or parsed.hostname != host or parsed.username is not None
                or parsed.fragment or profile['width'] * profile['height'] >= pixels
                or _rtsp_source_key(uri) == _rtsp_source_key(original['uri'])):
            continue
        result = media.probe_source(uri, user, password)
        if result.status == 'auth_failed':
            return 'auth_failed'
        if (result.status != 'ready' or result.video_codec != 'h264'
                or not 320 * 180 <= (result.width or 0) * (result.height or 0) < pixels):
            continue
        sid = str(uuid.uuid4())
        key = 'stream_' + sid
        # The drift worker deletes runtime keys absent from storage. Hold its
        # lock only across the temporary relay, decoded frame and atomic save.
        with media.MEDIA_LOCK:
            committed = False
            try:
                media.register_stream({**original, 'stream_key': key, 'uri': uri})
                media.snapshot_frame(key, rtsp_password=repository.rtsp_access_password())
                committed = repository.append_imported_live_profile(cid, original, sid, uri, result)
                return 'added' if committed else 'source_conflict'
            except media.SnapshotError:
                continue
            finally:
                if not committed:
                    media.discard_stream(key)
    return 'no_smaller_video'


def refresh_imported_mosaics(repository, target, inventory, keys=None):
    """Explicit imports and full sync only. Never probe on the background reader loop."""
    from .onvif_client import OnvifInspectionError
    selected = set(repository.selected_frigate_camera_uuids(target.target_id))
    identities = repository.camera_identity_links()
    for key, row in ImportStore(repository).links(target.target_id).items():
        if ((keys is not None and key not in keys) or row.get('state') != 'active'
                or row['camera_uuid'] not in selected or not row.get('created_camera')
                or len(row.get('sources', {})) != 1
                or list(row['original'].get('live', {}).get('streams', {})) not in ([], ['Main'])):
            continue
        try:
            status = _discover_mosaic(repository, row, inventory, identities)
        except OnvifInspectionError as exc:
            status = exc.code
        except Exception as exc:
            # Optional discovery must not undo a working takeover. Do not log URLs.
            status = type(exc).__name__
        print('frigate-mosaic: ' + json.dumps({'camera_uuid': row['camera_uuid'], 'status': status}), flush=True)


def _import_menu(row, role_streams, live_sources):
    """Upgrade implicit and Main-only views, retaining existing live conversions."""
    original = row['original'].get('live', {}).get('streams', {})
    if original and list(original) != ['Main']:
        return None
    main = original.get('Main') or next(iter(live_sources), None)
    if main and (main not in live_sources or len(live_sources) != 1):
        return None
    detect, record = role_streams['detect'], role_streams['record']
    low, high = row['aliases']['detect'], row['aliases']['record']
    if main:
        source = live_sources[main]
        if source['stream_uuid'] == record['stream_uuid']:
            high = main
        elif source['stream_uuid'] == detect['stream_uuid']:
            low = main
        elif record['stream_uuid'] == detect['stream_uuid']:
            # Some imports use one capture feed and a separate live-only feed.
            record, high = source, main
        else:
            return None  # A third independent live source is operator-owned.
    if detect['stream_uuid'] == record['stream_uuid']:
        # Leave existing single-source imports alone. Collapse a previous
        # two-choice menu when both roles are later assigned the same feed.
        prior = row.get('managed_camera', {}).get('live', {}).get('streams', {})
        if not {'Low Resolution', 'High Resolution'}.issubset(prior):
            return None
    return live_choices(detect, low, record, high)


def build_managed(repository, row, host, audio_mode='preserve'):
    camera = _camera(repository, row['camera_uuid'])
    role_streams = _role_streams(camera)
    if not camera['enabled'] or set(role_streams) != {'record', 'detect'}:
        raise FrigateApiError('stream_roles_missing')
    streams_by_id = {s['stream_uuid']: s for s in camera['streams']}
    aliases = row['aliases']
    streams = {}
    for role in ('record', 'detect'):
        streams[aliases[role]] = [relay_url(repository, host, role_streams[role], audio_mode)]
    live_sources = {}
    for alias, spec in row['live'].items():
        sid = spec['source_id']
        role = next((r for r, source_id in row['roles'].items() if source_id == sid), None)
        stream = role_streams[role] if role else streams_by_id.get(row['stream_map'][sid])
        if stream is None:
            raise FrigateApiError('live_stream_disabled')
        live_sources[alias] = stream
        source = relay_url(repository, host, stream, audio_mode)
        streams[alias] = [_live_source(source, spec['wrapper'], audio_mode)]
    originals = {**row.get('released_streams', {}), **row['original_streams']}
    for alias in row.get('released_streams', {}):
        if alias in streams:
            continue
        source = resolve_source('rtsp://127.0.0.1:8554/' + alias, originals)
        sid = digest(_rtsp_source_key(source['uri']))
        role = next((r for r, source_id in row['roles'].items() if source_id == sid), None)
        stream = role_streams[role] if role else streams_by_id.get(row['stream_map'].get(sid))
        if stream is None:
            raise FrigateApiError('stream_roles_missing')
        url = relay_url(repository, host, stream, audio_mode)
        streams[alias] = [_live_source(url, source['wrapper'], audio_mode)]
    managed = copy.deepcopy(row['original'])
    menu = _import_menu(row, role_streams, live_sources)
    if len(row.get('sources', {})) == 1 and list(row['original'].get('live', {}).get('streams', {})) in ([], ['Main']):
        live_id = repository.imported_live_profile(row['camera_uuid'])
        preview = streams_by_id.get(live_id)
        if preview and not preview['roles']:
            alias = aliases['record'] + '_mosaic'
            streams[alias] = [relay_url(repository, host, preview, audio_mode)]
            high = next(iter(live_sources), aliases['record'])
            menu = live_choices(preview, alias, role_streams['record'], high)
        elif 'mosaic' in aliases:
            # A later manual choice must never reference a disabled preview.
            streams[aliases['mosaic']] = streams[aliases['record']]
    if menu:
        managed.setdefault('live', {})['streams'] = menu
    inputs = []
    # Keep all original non-source tuning. Split a combined Record/Detect
    # input so later role changes do not require changing capture topology.
    original_inputs = managed.get('ffmpeg', {}).get('inputs', [])
    for inp in original_inputs:
        assigned = set(inp.get('roles') or [])
        if len(original_inputs) == 1:
            # The saved role list omits Frigate's implicit Record/Detect pair.
            # Both explicit readers are needed after the input is split.
            assigned.update(('record', 'detect'))
        for role in ('record', 'detect'):
            if role in assigned:
                changed = copy.deepcopy(inp)
                changed.update(path=f'rtsp://127.0.0.1:8554/{aliases[role]}', roles=[role])
                if 'input_args' not in changed:
                    changed['input_args'] = 'preset-rtsp-restream'
                if 'audio' in assigned and role == next(r for r in ('record', 'detect') if r in assigned):
                    changed['roles'].append('audio')
                inputs.append(changed)
        if not any(r in assigned for r in ('record', 'detect')):
            raise FrigateApiError('unsupported_input_roles')
    managed.setdefault('ffmpeg', {})['inputs'] = inputs
    return managed, streams


def _media_aliases(camera, streams):
    """All aliases an entry reads, including nested capture/live aliases."""
    found = set()

    def visit(value, trail=()):
        if not isinstance(value, str) or len(trail) > MAX_SOURCES:
            raise FrigateApiError('unsafe_handoff_source')
        if value.startswith('ffmpeg:'):
            value = value[7:].split('#', 1)[0]
        if value in streams:
            if value in trail:
                raise FrigateApiError('relay_cycle')
            found.add(value)
            sources = streams[value]
            for source in sources if isinstance(sources, list) else [sources]:
                visit(source, (*trail, value))
            return
        u = urllib.parse.urlsplit(value)
        if u.scheme in {'rtsp', 'rtsps'} and u.hostname in {'localhost', '127.0.0.1', '::1'} and (u.port or 554) == 8554:
            alias = u.path.lstrip('/')
            if alias in trail:
                raise FrigateApiError('relay_cycle')
            if alias in streams:
                found.add(alias)
                sources = streams[alias]
                for source in sources if isinstance(sources, list) else [sources]:
                    visit(source, (*trail, alias))

    for item in camera.get('ffmpeg', {}).get('inputs', []):
        visit(item.get('path', ''))
    for alias in camera.get('live', {}).get('streams', {}).values():
        if alias in streams:
            visit('rtsp://127.0.0.1:8554/' + alias)
    return found


def _check_original(client, row):
    raw = client.raw_config()
    paused = row.get('handoff') and row.get('state') in {'paused', 'applying'}
    expected = row['paused_camera'] if paused else row['original']
    if raw.get('cameras', {}).get(row['key']) != expected:
        raise FrigateApiError('configuration_changed_refresh_preview')
    if any(alias in other.get('live', {}).get('streams', {}).values() or name == alias
           for name, other in raw.get('cameras', {}).items() if name != row['key']
           for alias in row['live']):
        raise FrigateApiError('configuration_changed_refresh_preview')
    for alias, value in row['original_streams'].items():
        if paused and alias in row.get('released_streams', {}):
            value = row['paused_streams'][alias]
        if raw.get('go2rtc', {}).get('streams', {}).get(alias) != value:
            raise FrigateApiError('configuration_changed_refresh_preview')
    if paused and any(raw.get('go2rtc', {}).get('streams', {}).get(alias) != value for alias, value in row['paused_streams'].items()):
        raise FrigateApiError('configuration_changed_refresh_preview')


def _wait_capture(client, keys, expected_inputs=None):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            stats = client.stats()
            if all(float(stats.get(k, {}).get('camera_fps') or 0) > 0 for k in keys):
                if expected_inputs is not None:
                    if not _running_inputs_match(client, keys[0], expected_inputs):
                        time.sleep(1)
                        continue
                return
        except FrigateApiError:
            pass
        time.sleep(1)
    raise FrigateApiError('capture_verification_failed')


# Restart readiness and media readiness are separate budgets. A busy recorder
# can take longer than the capture deadline just to stop its old workers.
RESTART_READY_TIMEOUT_SECONDS = 180
RESTORE_RETRY_TIMEOUT_SECONDS = 180


def _temporary_api_error(exc):
    return exc.code in {'target_unavailable', 'invalid_response'} or (
        exc.code == 'request_rejected' and (exc.upstream_status in {502, 503, 504}
        or exc.upstream_status == 500 and exc.stage in {'restore_read', 'restart_read'})
    )


def _running_inputs_match(client, key, expected_inputs):
    paths = client.raw_paths().get('cameras', {}).get(key, {}).get('ffmpeg', {}).get('inputs', [])
    def simplify(items):
        result = []
        for item in items:
            roles = set(item.get('roles') or [])
            # Frigate assigns Record and Detect to its sole input, even when
            # saved YAML declares only one role. Preserve Audio and unknown
            # roles so real changes still fail the ownership check.
            if len(items) == 1:
                roles.update(('record', 'detect'))
            result.append({'path': item['path'], 'roles': sorted(roles)})
        return result
    return simplify(paths) == simplify(expected_inputs)


def _request_restart(client):
    try:
        client.restart()
    except FrigateApiError as exc:
        # A dropped acknowledgement can still mean Frigate accepted the restart.
        if not _temporary_api_error(exc):
            raise


def _restart(client):
    try:
        before = client.service_started_at()
    except FrigateApiError as exc:
        raise exc.with_context(stage='restart_read') from exc
    _request_restart(client)
    deadline = time.monotonic() + RESTART_READY_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        try:
            # last_updated - integer uptime can drift by less than one second.
            # The old process may still serve healthy-looking capture statistics.
            if client.service_started_at() > before + 1:
                client.config()
                return
        except FrigateApiError as exc:
            # Startup can briefly return 500 while IPC workers initialize.
            if not _temporary_api_error(exc) and not (exc.code == 'request_rejected' and exc.upstream_status == 500):
                raise
        time.sleep(1)
    raise FrigateApiError('target_unavailable')


def _restart_and_wait_capture(client, key, expected_inputs):
    _restart(client)
    _wait_capture(client, [key], expected_inputs)


def _wait_record_reader(client, row):
    """Detection FPS alone cannot prove a separate Record input is receiving."""
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            if not client.config()['cameras'][row['key']].get('record', {}).get('enabled', True):
                return
            stream = client.runtime_streams().get(row['aliases']['record'], {})
            if stream.get('consumers') and any(int(p.get('bytes_recv') or 0) > 0 for p in stream.get('producers', [])):
                return
        except FrigateApiError:
            pass
        time.sleep(1)
    raise FrigateApiError('recording_verification_failed')


def _release_reader(repository, target, row, client, progress):
    # Do not disturb an offline entry or mistake authentication failure for
    # session contention. This path is called only for unavailable/timeouts.
    if not float(client.stats().get(row['key'], {}).get('camera_fps') or 0) > 0:
        raise FrigateApiError('source_unavailable')
    _check_original(client, row)
    raw = client.raw_config()
    streams = raw.get('go2rtc', {}).get('streams', {})
    aliases = _media_aliases(row['original'], streams) | set(row['original_streams'])
    for name, other in raw.get('cameras', {}).items():
        if name != row['key'] and aliases & _media_aliases(other, streams):
            raise FrigateApiError('shared_handoff_source')
    for alias, sources in streams.items():
        if alias not in aliases and aliases & _media_aliases(
            {'ffmpeg': {'inputs': [{'path': s} for s in (sources if isinstance(sources, list) else [sources])]}}, streams
        ):
            raise FrigateApiError('shared_handoff_source')
    paused = copy.deepcopy(row['original'])
    paused['enabled'] = False
    row.update(handoff=True, release_required=True, state='releasing', configuration_status='restore_required', paused_camera=paused,
               released_streams={alias: streams[alias] for alias in aliases},
               paused_streams={alias: ['rtsp://127.0.0.1:1/camadmiral-handoff'] for alias in aliases},
               target_api_url=target.api_url, aliases={})
    store = ImportStore(repository)
    store.save_link(target.target_id, row['key'], row)
    progress('releasing_original')
    _check_original(client, row)
    client.set_config({'cameras': {row['key']: paused}, 'go2rtc': {'streams': row['paused_streams']}}, requires_restart=True)
    _restart(client)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            actual = client.config().get('cameras', {}).get(row['key'], {})
            if actual.get('enabled') is False and not float(client.stats().get(row['key'], {}).get('camera_fps') or 0):
                row['state'] = 'paused'
                store.save_link(target.target_id, row['key'], row)
                _check_original(client, row)
                return
        except FrigateApiError:
            pass
        time.sleep(1)
    raise FrigateApiError('handoff_release_failed')


def _camera_write(row, desired, current):
    # config/set merges mappings. Remove the temporary flag when the original
    # relied on Frigate's default instead of leaving enabled:false behind.
    # Frigate rejects deleting an absent key, including a repeated restore.
    current = current or {}
    result = dict(desired)
    if row.get('handoff') and 'enabled' not in desired and 'enabled' in current:
        result['enabled'] = ''
    if 'live' in current and 'live' not in desired:
        result['live'] = ''
    elif 'streams' in current.get('live', {}):
        menu = desired['live'].get('streams')
        result['live'] = {**desired['live'], 'streams': live_patch(current['live']['streams'], menu)
                          if menu is not None else ''}
    return result


def _probe_import(row, uri, username='', password=''):
    # Allow a bounded grace period for a camera to free its just-closed RTSP
    # session. This never turns invalid media or rejected credentials into ready.
    attempts = 3 if row.get('handoff') else 1
    for attempt in range(attempts):
        result = probe_source(uri, username, password)
        if result.status not in {'unavailable', 'timeout'} or attempt == attempts - 1:
            return result
        time.sleep(1)


def restore(repository, target, key, client=None, reconcile_media=None):
    client = client or FrigateClient(target)
    deadline = time.monotonic() + RESTORE_RETRY_TIMEOUT_SECONDS
    while True:
        try:
            return _restore_once(repository, target, key, client, reconcile_media)
        except FrigateApiError as exc:
            if not _temporary_api_error(exc) or time.monotonic() >= deadline:
                raise
            # Re-read the journal and recheck ownership after every outage or
            # uncertain save. Never replay a stale snapshot over operator edits.
            time.sleep(1)


def _finish_restore(repository, target, key, row, client, store):
    if row.get('camera_uuid'):
        repository.deselect_frigate_camera(target.target_id, row['camera_uuid'])
        repository.remove_frigate_binding(target.target_id, row['camera_uuid'])
    for alias in row.get('aliases', {}).values():
        try:
            client.delete_runtime_stream(alias)
        except FrigateApiError:
            pass
    store.delete_link(target.target_id, key)


def _restore_guard(row, current):
    key = row['key']
    actual = current.get('cameras', {}).get(key)
    # Do not clobber edits made after takeover. An operator must resolve them.
    if actual not in (row['original'], row.get('managed_camera'), row.get('paused_camera')):
        raise FrigateApiError('rollback_configuration_conflict')
    owned_streams = row.get('managed_streams', {})
    configured = current.get('go2rtc', {}).get('streams', {})
    originals = {**row.get('released_streams', {}), **row['original_streams']}
    for alias, value in owned_streams.items():
        if row.get('handoff') and actual == row.get('paused_camera') and configured.get(alias) == row.get('paused_streams', {}).get(alias):
            continue
        if configured.get(alias) not in (value, originals.get(alias)):
            raise FrigateApiError('rollback_configuration_conflict')
    for alias, value in row.get('released_streams', {}).items():
        if configured.get(alias) not in (row.get('paused_streams', {}).get(alias), value, owned_streams.get(alias)):
            raise FrigateApiError('rollback_configuration_conflict')
    return actual, configured, originals


def _restore_once(repository, target, key, client, reconcile_media):
    store = ImportStore(repository)
    row = store.links(target.target_id).get(key)
    if row is None:
        raise FrigateApiError('import_not_found')
    if row.get('target_api_url', target.api_url) != target.api_url:
        raise FrigateApiError('rollback_target_changed')
    try:
        current = client.raw_config()
    except FrigateApiError as exc:
        raise exc.with_context(stage='restore_read') from exc
    actual, configured, originals = _restore_guard(row, current)
    # A newly created relay must relinquish its camera slot when returning the
    # original reader. Retain its data; never disable a reused/operator camera.
    if row.get('handoff') and row.get('created_camera'):
        if not row.get('camera_uuid') and row.get('candidate_id'):
            prior = repository.adoption_for_candidate(row['candidate_id'])
            if prior:
                row['camera_uuid'] = prior['camera_uuid']
        if row.get('camera_uuid'):
            with repository.connect() as c:
                other = c.execute('SELECT 1 FROM frigate_camera_selections WHERE camera_uuid=? AND target_id<>? LIMIT 1',
                                  (row['camera_uuid'], target.target_id)).fetchone()
            if other:
                raise FrigateApiError('restore_media_in_use')
            repository.set_camera_enabled(row['camera_uuid'], False)
            if reconcile_media:
                reconcile_media()
    original_saved = (actual == row['original']
                      and all(configured.get(alias) == value for alias, value in originals.items())
                      and not any(alias in configured for alias in row.get('aliases', {}).values()))
    running_original = False
    if original_saved:
        try:
            running_original = (client.config().get('cameras', {}).get(key, {}).get('enabled', True)
                                and float(client.stats().get(key, {}).get('camera_fps') or 0) > 0
                                and _running_inputs_match(client, key, row['original']['ffmpeg']['inputs']))
        except FrigateApiError as exc:
            raise exc.with_context(stage='restore_read') from exc
    if running_original:
        # A previous process can lose the reply after restoring healthy video.
        # Clear that journal without writing configuration or restarting again.
        _finish_restore(repository, target, key, row, client, store)
        return
    client.set_config({'cameras': {key: _camera_write(row, row['original'], actual)}, 'go2rtc': {'streams': {
        **{alias: '' for alias in row.get('aliases', {}).values() if alias in configured},
        **row.get('released_streams', {}), **row['original_streams']}}}, requires_restart=True)
    if row.get('camera_uuid'):
        repository.deselect_frigate_camera(target.target_id, row['camera_uuid'])
        repository.remove_frigate_binding(target.target_id, row['camera_uuid'])
    row['state'] = 'restored'
    store.save_link(target.target_id, key, row)
    _restart_and_wait_capture(client, key, row['original']['ffmpeg']['inputs'])
    _finish_restore(repository, target, key, row, client, store)


def execute(repository, target, job_id, selected, keep_existing, inventory, reconcile_media,
            client=None):
    if len(selected) > 1:
        from .frigate_batch import execute_batch
        return execute_batch(repository, target, job_id, selected, keep_existing, inventory, reconcile_media, client)
    client = client or FrigateClient(target)
    store = ImportStore(repository)
    job = store.job(target.target_id, job_id)
    if job['api_url'] != target.api_url:
        raise FrigateApiError('target_changed_refresh_preview')
    keys = {r['key'] for r in job['cameras']}
    if not selected or len(selected) != len(set(selected)) or not set(selected) <= keys:
        raise FrigateApiError('invalid_selection')
    start_job(job, selected, keep_existing)
    store.save_job(target.target_id, job)
    for row in job['cameras']:
        if row['key'] not in selected or row.get('status') == 'applied':
            continue
        def progress(phase, stream_index=None, stream_total=None):
            row.update(status='running', phase=phase, stream_index=stream_index, stream_total=stream_total)
            store.save_job(target.target_id, job)

        try:
            if row['category'] == 'managed':
                row['status'] = 'already_managed'
                continue
            if not row['enabled']:
                row['status'] = 'pending'
                continue
            accepted = row['key'] in keep_existing and row.get('can_keep_existing')
            if not row['can_import'] and not accepted:
                row['status'] = 'pending'
                continue
            row['reason'] = None
            progress('checking_configuration')
            # A journal survives a process crash between Frigate save, restart,
            # and acknowledgement. Restore that transaction before retrying.
            previous = store.links(target.target_id).get(row['key'])
            if previous:
                if previous.get('state') == 'active':
                    row.update(status='applied', camera_uuid=previous['camera_uuid'])
                    continue
                progress('restoring_original')
                restore(repository, target, row['key'], client, reconcile_media)
                row['configuration_status'] = 'restored'
            row['configuration_status'] = row.get('configuration_status') or 'unchanged'
            for field in ('handoff', 'paused_camera', 'released_streams', 'paused_streams'):
                row.pop(field, None)
            row['state'] = 'preparing'
            _check_original(client, row)
            _refresh_masked_import_sources(row, client)
            if row.get('camera_uuid') and any(link['camera_uuid'] == row['camera_uuid'] for key, link in store.links(target.target_id).items() if key != row['key']):
                raise FrigateApiError('camera_already_linked')
            candidate_id = 'frigate-import:' + target.target_id + ':' + row['key']
            row.update(candidate_id=candidate_id, import_job_id=job_id)
            if row.get('camera_uuid') is None:
                prior = repository.adoption_for_candidate(candidate_id)
                if prior is not None:
                    expected = {role: 'import-' + sid[:24] for role, sid in row['roles'].items()}
                    credentials = repository.credentials_for_candidate(candidate_id)
                    source = next(iter(row['sources'].values()))
                    if prior['role_tokens'] != expected or credentials != (source['username'], source['password']):
                        raise FrigateApiError('camera_changed_refresh_preview')
                    row['camera_uuid'] = prior['camera_uuid']
                    row['created_camera'] = True
                    row['stream_map'] = {sid: next(s['stream_uuid'] for s in prior['streams']
                                                 if s['profile_token'] == 'import-' + sid[:24]) for sid in row['sources']}
            if row.get('release_required'):
                _release_reader(repository, target, row, client, progress)
            if row.get('camera_uuid') is None:
                row['created_camera'] = True
                profiles = []
                for index, (sid, src) in enumerate(row['sources'].items(), 1):
                    progress('validating_source', index, len(row['sources']))
                    result = _probe_import(row, src['uri'], src['username'], src['password'])
                    if result.status in {'unavailable', 'timeout'} and not row.get('handoff'):
                        _release_reader(repository, target, row, client, progress)
                        progress('validating_source', index, len(row['sources']))
                        result = _probe_import(row, src['uri'], src['username'], src['password'])
                    if result.status != 'ready':
                        raise FrigateApiError('source_' + result.status)
                    profiles.append(_profile(src, result, sid))
                source = next(iter(row['sources'].values()))
                progress('adding_camera')
                adoption = repository.adopt({'candidate_uuid': candidate_id,
                                             'display_name': row['name'], 'ip': urllib.parse.urlsplit(source['uri']).hostname},
                                            source['username'], source['password'], profiles,
                                            {role: 'import-' + sid[:24] for role, sid in row['roles'].items()},
                                            camera_origin='direct',
                                            reject_source_keys={_rtsp_source_key(s['uri']) for s in row['sources'].values()})
                row['camera_uuid'] = adoption['camera_uuid']
                row['stream_map'] = {sid: next(s['stream_uuid'] for s in adoption['streams']
                                             if s['profile_token'] == 'import-' + sid[:24]) for sid in row['sources']}
                if row.get('handoff'):
                    store.save_link(target.target_id, row['key'], row)
                store.save_job(target.target_id, job)
            if row.get('match_signature') and row['match_signature'] != match_signature(repository, row['camera_uuid']):
                raise FrigateApiError('camera_changed_refresh_preview')
            progress('preparing_relay')
            if row.get('created_camera'):
                repository.set_camera_enabled(row['camera_uuid'], True)
            host = _target_host(repository, target, inventory)
            camera = _camera(repository, row['camera_uuid'])
            relevant_streams = [s for s in camera['streams'] if s['stream_uuid'] in row['stream_map'].values()]
            for attempt in range(2):
                reconcile_media()
                try:
                    for index, stream in enumerate(relevant_streams, 1):
                        progress('validating_relay', index, len(relevant_streams))
                        result = _probe_import(row, relay_url(repository, host, stream), 'camadmiral', repository.rtsp_access_password())
                        if result.status != 'ready':
                            raise FrigateApiError('relay_' + result.status)
                        try:
                            snapshot_frame(stream['stream_key'], rtsp_password=repository.rtsp_access_password(), width=320)
                        except SnapshotError:
                            raise FrigateApiError('relay_video_unavailable') from None
                    break
                except FrigateApiError as exc:
                    if attempt or row.get('handoff') or exc.code not in {'relay_unavailable', 'relay_timeout'}:
                        raise
                    _release_reader(repository, target, row, client, progress)
            row['aliases'] = {role: 'camadmiral_' + row['camera_uuid'].replace('-', '_') + '_import_' + role
                              for role in ('record', 'detect')}
            managed, streams = build_managed(repository, row, host, (repository.frigate_target(target.target_id) or {}).get('audio_mode', 'preserve'))
            row.update(state='applying', configuration_status='restore_required', managed_camera=managed, managed_streams=streams)
            store.save_link(target.target_id, row['key'], row)
            # Recheck immediately before writing; Frigate has no CAS endpoint.
            _check_original(client, row)
            progress('saving_frigate')
            expected_camera = row['paused_camera'] if row.get('handoff') else row['original']
            client.set_config({'cameras': {row['key']: _camera_write(row, managed, expected_camera)}, 'go2rtc': {'streams': streams}}, requires_restart=True)
            progress('waiting_for_frigate')
            _restart_and_wait_capture(client, row['key'], managed['ffmpeg']['inputs'])
            if row.get('handoff'):
                _wait_record_reader(client, row)
            saved = client.raw_config()
            if saved.get('cameras', {}).get(row['key']) != managed:
                raise FrigateApiError('saved_configuration_mismatch')
            progress('learning_identity')
            try:
                from .camera_identity import learn_import_identity
                learn_import_identity(repository, row['camera_uuid'], inventory)
            except Exception:
                # Video import remains useful for cameras with no discoverable
                # stable identity. Their management UI offers explicit linking.
                pass
            row['identity_status'] = 'verified' if row['camera_uuid'] in repository.camera_identity_links() else 'unavailable'
            repository.select_frigate_camera(target.target_id, row['camera_uuid'])
            role_streams = _role_streams(camera)
            h = digest({'camera': managed, 'streams': streams})
            repository.record_frigate_attempt(target.target_id, row['camera_uuid'], row['key'],
                                              role_streams['record']['stream_uuid'], role_streams['detect']['stream_uuid'], h)
            repository.complete_frigate_attempt(target.target_id, row['camera_uuid'], status='applied', applied_hash=h)
            source_revision = _camera_source_revisions(client, row, camera,
                source_connection_revisions(repository.managed_stream_runtime_sources()))
            if source_revision is not None:
                row['relay_source_revisions'] = source_revision
            row.update(state='active', status='applied', reason=None, configuration_status=None, phase=None, stream_index=None, stream_total=None, relay_runtime_revision=_relay_runtime_revision(repository))
            store.save_link(target.target_id, row['key'], row)
        except Exception as exc:
            from .frigate_batch import _failure_event
            _failure_event('row_failed', row.get('phase'), exc, row)
            row.update(status='error', reason=exc.code if isinstance(exc, FrigateApiError) else 'import_failed')
            link = store.links(target.target_id).get(row['key'])
            if link and link.get('state') in {'releasing', 'paused', 'applying', 'restored'}:
                try:
                    progress('restoring_original')
                    restore(repository, target, row['key'], client, reconcile_media)
                    row.update(state='restored', configuration_status='restored')
                except Exception:
                    row['reason'] = 'rollback_required'
                    row['configuration_status'] = 'restore_required'
            row['status'] = 'error'
        finally:
            row.update(phase=None, stream_index=None, stream_total=None)
            store.save_job(target.target_id, job)
    job['status'] = 'completed'
    store.save_job(target.target_id, job)
    return job


def recover_handoffs(repository, reconcile_media, client_factory=FrigateClient):
    """Resume restoration after a crash while the old reader was released."""
    from .frigate import FrigateTarget
    store = ImportStore(repository)
    for saved in repository.frigate_targets():
        target = FrigateTarget(saved['target_id'], saved['name'], saved['api_url'])
        from .frigate_batch import recover_batches
        pending_batches = recover_batches(repository, target, reconcile_media, client_factory(target))
        for key, row in store.links(target.target_id).items():
            if row.get('batch_job_id') in pending_batches:
                continue
            if not row.get('handoff') or row.get('state') == 'active':
                continue
            reason = 'interrupted_import'
            try:
                restore(repository, target, key, client_factory(target), reconcile_media)
            except Exception:
                reason = 'rollback_required'
            if row.get('import_job_id'):
                try:
                    job = store.job(target.target_id, row['import_job_id'])
                except FrigateApiError:
                    continue
                for camera in job['cameras']:
                    if camera['key'] == key:
                        camera.update(status='error', reason=reason, phase=None,
                                      configuration_status='restored' if reason == 'interrupted_import' else 'restore_required')
                job['status'] = 'error'
                store.save_job(target.target_id, job)


def _missing_runtime_yaml(exc):
    return (exc.code == 'request_rejected' and exc.upstream_status == 400
            and exc.upstream_detail in {'yaml: path not exist',
                'Failed to delete stream: yaml: path not exist'})


def _delete_runtime_alias(client, alias, source):
    # go2rtc deletes the live entry before trying to patch its generated YAML.
    # A missing YAML path is harmless only when the live deletion is observed.
    for attempt in range(2):
        try:
            client.delete_runtime_stream(alias)
            return
        except FrigateApiError as exc:
            if not _missing_runtime_yaml(exc):
                raise
            if alias not in client.runtime_streams():
                return
            if attempt:
                raise
            client.set_runtime_stream(alias, source)


def _refresh_imported_readers(client, row):
    # A stable downstream URL can now supply different codec parameters.
    # Recreate only owned aliases so Frigate discards its cached upstream SDP.
    configured = client.raw_config().get("go2rtc", {}).get("streams", {})
    sources = row["managed_streams"]
    if any(configured.get(alias) != values or not isinstance(values, list)
           or len(values) != 1 or not isinstance(values[0], str)
           for alias, values in sources.items()):
        raise FrigateApiError("import_source_conflict")
    runtime = client.runtime_streams()
    error = None
    try:
        for alias in sorted(sources):
            if alias not in runtime:
                continue
            _delete_runtime_alias(client, alias, sources[alias][0])
    except FrigateApiError as exc:
        error = exc
    finally:
        # Restore every owned alias, including after an ambiguous operation.
        for alias in sorted(sources):
            try:
                client.set_runtime_stream(alias, sources[alias][0])
            except FrigateApiError as exc:
                error = error or exc
    if error is not None:
        raise error


def _known_offline_required_roles(camera):
    roles = _role_streams(camera)
    return any(roles.get(role, {}).get("health_status") == "offline" for role in ("record", "detect"))


def _saved_control(raw, camera, path, default):
    value = default
    for source in (raw, camera):
        for key in path:
            if not isinstance(source, dict) or key not in source:
                break
            source = source[key]
        else:
            value = source
    return value


def _guard_restart_runtime_controls(raw, live, links):
    # A full restart restores disk settings. Do not discard unrelated runtime
    # pauses or UI controls while recovering our own temporary capture pause.
    controls = {("enabled",): True, ("detect", "enabled"): False,
                ("motion", "enabled"): True, ("record", "enabled"): False,
                ("snapshots", "enabled"): False, ("audio", "enabled"): False,
                ("birdseye", "enabled"): True, ("notifications", "enabled"): False,
                ("review", "alerts", "enabled"): True,
                ("review", "detections", "enabled"): True,
                ("onvif", "autotracking", "enabled"): False,
                ("objects", "genai", "enabled"): False,
                ("review", "genai", "enabled"): False,
                ("audio_transcription", "live_enabled"): False}
    for key, camera in live.get("cameras", {}).items():
        for path, default in controls.items():
            value = _saved_control({}, camera, path, None)
            if value is None:
                continue
            if path == ("enabled",) and links.get(key, {}).get("capture_resume_pending"):
                continue
            expected = _saved_control(raw, raw.get("cameras", {}).get(key, {}), path, default)
            if value != expected:
                print("frigate: automatic restart blocked by runtime control override at " + ".".join(path), flush=True)
                raise FrigateApiError("import_source_conflict")


def _resume_owned_capture_pauses(repository, target, client, links, pending):
    # Runtime overrides can survive a native Frigate restart independently of
    # saved YAML. Resume only our journaled pauses before waiting for frames.
    raw = client.raw_config()
    if digest(raw) != pending['raw_hash']:
        raise FrigateApiError('import_source_conflict')
    selected = set(repository.selected_frigate_camera_uuids(target.target_id))
    live = client.config().get('cameras', {})
    for key, row in links.items():
        if (not row.get('capture_resume_pending') or row.get('state') != 'active'
                or row['camera_uuid'] not in selected):
            continue
        camera = _camera(repository, row['camera_uuid'])
        saved = raw.get('cameras', {}).get(key, {})
        if not camera['enabled'] or not saved.get('enabled', True):
            continue
        configured = raw.get('go2rtc', {}).get('streams', {})
        if (saved.get('ffmpeg', {}).get('inputs') != row['managed_camera'].get('ffmpeg', {}).get('inputs')
                or any(configured.get(alias) != value for alias, value in row['managed_streams'].items())):
            raise FrigateApiError('import_source_conflict')
        if live.get(key, {}).get('enabled', True):
            continue
        print('frigate-reader-recovery: ' + json.dumps({
            'event': 'owned_pause_resume_requested', 'at_epoch': time.time(),
            'camera_uuid': row['camera_uuid']}, sort_keys=True), flush=True)
        # Keep both journals until all capture/record readers verify. An
        # uncertain ON reply is retried without dispatching another restart.
        budget = row.setdefault("reader_recovery", {})
        if budget.get("resume_attempts", 0) >= READER_RECOVERY_MAX_ATTEMPTS:
            raise FrigateApiError("manual_restart_required")
        if time.time() < budget.get("resume_retry_after", 0):
            raise FrigateApiError("reader_recovery_cooldown")
        budget.update(resume_attempts=budget.get("resume_attempts", 0) + 1,
                      resume_retry_after=time.time() + READER_RECOVERY_COOLDOWN_SECONDS)
        ImportStore(repository).save_link(target.target_id, key, row)
        client.set_runtime_camera_enabled(key, True)
        print('frigate-reader-recovery: ' + json.dumps({
            'event': 'owned_pause_resumed', 'at_epoch': time.time(),
            'camera_uuid': row['camera_uuid']}, sort_keys=True), flush=True)


def _restart_imported_target(repository, target, client, links, trigger, *, reason="targeted_recovery_failed"):
    # Background reconciliation must never restart the shared recorder. An
    # existing journal may describe a restart already accepted by an old build;
    # keep verifying that operation, but never dispatch a new one here.
    if not trigger.get("target_restart"):
        trigger.setdefault("reader_recovery", {})["blocked"] = True
        ImportStore(repository).save_link(target.target_id, trigger["key"], trigger)
        print('frigate-reader-recovery: ' + json.dumps({
            'event': 'restart_blocked', 'at_epoch': time.time(),
            'camera_uuid': trigger['camera_uuid'], 'reason': reason,
        }, sort_keys=True), flush=True)
        raise FrigateApiError("manual_restart_required")
    started = time.monotonic()
    store = ImportStore(repository)
    pending = trigger.get("target_restart")
    raw = client.raw_config()
    if digest(raw) != pending["raw_hash"]:
        raise FrigateApiError("import_source_conflict")
    deadline = time.monotonic() + READER_RESTART_VERIFY_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        try:
            if client.service_started_at() > pending["started_before"] + 2:
                break
        except FrigateApiError:
            pass
        time.sleep(0.5)
    else:
        raise FrigateApiError("capture_verification_failed")
    _resume_owned_capture_pauses(repository, target, client, links, pending)
    _wait_capture(client, pending["active_keys"])
    if digest(client.raw_config()) != pending["raw_hash"]:
        raise FrigateApiError("import_source_conflict")
    selected = set(repository.selected_frigate_camera_uuids(target.target_id))
    configured = raw.get("go2rtc", {}).get("streams", {})
    verified = []
    for key, row in links.items():
        if row.get("state") != "active" or row["camera_uuid"] not in selected:
            continue
        camera = _camera(repository, row["camera_uuid"])
        if not camera["enabled"] or _known_offline_required_roles(camera):
            continue
        if any(configured.get(alias) != values for alias, values in row["managed_streams"].items()):
            continue
        if raw.get("cameras", {}).get(key, {}).get("enabled", True):
            _wait_record_reader(client, row)
        verified.append((key, row))
    # Verify the whole recoverable set before committing any marker. Keep the
    # triggering journal until its peers have been committed successfully.
    source_revisions = source_connection_revisions(repository.managed_stream_runtime_sources())
    for key, row in sorted(verified, key=lambda item: item[0] == trigger["key"]):
        source_revision = _camera_source_revisions(client, row, _camera(repository, row['camera_uuid']), source_revisions)
        if source_revision is not None:
            row['relay_source_revisions'] = source_revision
        row["relay_runtime_revision"] = pending["runtime_revision"]
        row["relay_address_revision"] = pending["address_revisions"].get(row["camera_uuid"])
        row.pop("capture_resume_pending", None)
        row.pop("target_restart", None)
        row.pop('source_recovery_pending', None)
        store.save_link(target.target_id, key, row)
    # The triggering row may have been deselected while the reply was uncertain.
    trigger.pop("target_restart", None)
    trigger.pop("capture_resume_pending", None)
    trigger.pop('source_recovery_pending', None)
    store.save_link(target.target_id, trigger["key"], trigger)
    print('frigate-reader-recovery: ' + json.dumps({
        'event': 'restart_verified', 'at_epoch': time.time(),
        'camera_uuid': trigger['camera_uuid'],
        'verification_seconds': round(time.monotonic() - started, 3)}, sort_keys=True), flush=True)


def _refresh_capture(repository, target, client, links, row):
    store = ImportStore(repository)
    budget = row.setdefault("reader_recovery", {})
    now = time.time()
    if budget.get("blocked") or budget.get("attempts", 0) >= READER_RECOVERY_MAX_ATTEMPTS:
        raise FrigateApiError("manual_restart_required")
    if now < budget.get("retry_after", 0):
        raise FrigateApiError("reader_recovery_cooldown")
    # Persist before OFF: neither process restarts nor changing source revisions
    # replenish a failed recovery's budget.
    budget.update(attempts=budget.get("attempts", 0) + 1,
                  retry_after=now + READER_RECOVERY_COOLDOWN_SECONDS)
    row["capture_resume_pending"] = True
    store.save_link(target.target_id, row["key"], row)
    try:
        client.set_runtime_camera_enabled(row["key"], False)
    except FrigateApiError:
        try:
            _restart_imported_target(repository, target, client, links, row, reason='runtime_pause_failed')
        except FrigateApiError:
            if not row.get("target_restart"):
                # A safety guard rejected global restart before dispatch.
                try:
                    client.set_runtime_camera_enabled(row["key"], True)
                except FrigateApiError:
                    # Keep the owned-pause journal for bounded resume retries;
                    # a lost ON reply must not hide the required user action.
                    pass
                else:
                    row.pop("capture_resume_pending", None)
                    store.save_link(target.target_id, row["key"], row)
            raise
        return True
    error = None
    try:
        _refresh_imported_readers(client, row)
    except FrigateApiError as exc:
        error = exc
    try:
        client.set_runtime_camera_enabled(row["key"], True)
    except FrigateApiError:
        _restart_imported_target(repository, target, client, links, row, reason='runtime_resume_failed')
        return True
    row.pop("capture_resume_pending", None)
    store.save_link(target.target_id, row["key"], row)
    if error is not None:
        if _missing_runtime_yaml(error):
            _restart_imported_target(repository, target, client, links, row, reason='runtime_alias_missing')
            return True
        raise error
    return False


def _camera_source_revisions(client, row, camera, revisions):
    if not revisions:
        return None
    record_enabled = client.config().get('cameras', {}).get(row['key'], {}).get('record', {}).get('enabled', True)
    roles = {'record', 'detect'} if record_enabled else {'detect'}
    required = {stream['stream_uuid'] for stream in camera['streams'] if roles & set(stream['roles'])}
    if not required or not required <= revisions.keys():
        return None
    return {key: revisions[key] for key in required}


def _relay_video_ready(repository, client, row, camera):
    # Do not pause downstream readers or wait for a recorder restart while the
    # upstream is unavailable. That would hold the media lock and prevent an
    # independent address/identity correction from restoring the source.
    record = client.config().get('cameras', {}).get(row['key'], {}).get('record', {}).get('enabled', True)
    roles = {'record', 'detect'} if record else {'detect'}
    streams = {stream['stream_uuid']: stream for stream in camera['streams']
               if stream.get('enabled', True) and roles & set(stream.get('roles', []))}
    if not streams:
        return False
    password = repository.rtsp_access_password()
    for stream in streams.values():
        try:
            snapshot_frame(stream['stream_key'], rtsp_password=password, width=320)
        except SnapshotError:
            print('frigate: reader recovery waiting for source video camera=' + row['camera_uuid'], flush=True)
            return False
    return True


def _reader_media_ready(client, row):
    camera = client.config().get('cameras', {}).get(row['key'], {})
    if not camera.get('enabled', True) or not float(client.stats().get(row['key'], {}).get('camera_fps') or 0) > 0:
        return False
    if not _running_inputs_match(client, row['key'], row['managed_camera']['ffmpeg']['inputs']):
        return False
    if camera.get('record', {}).get('enabled', True):
        stream = client.runtime_streams().get(row['aliases']['record'], {})
        return bool(stream.get('consumers') and any(int(p.get('bytes_recv') or 0) > 0 for p in stream.get('producers', [])))
    return True


def _reader_video_matches(client, row, camera, revisions):
    signatures = getattr(revisions, 'video_signatures', {})
    if not signatures:
        return True
    live = client.config().get('cameras', {}).get(row['key'], {})
    roles = {'detect', 'record'} if live.get('record', {}).get('enabled', True) else {'detect'}
    streams = _role_streams(camera)
    runtime = client.runtime_streams()
    for role in roles:
        expected = signatures.get(streams[role]['stream_uuid'], set())
        actual = set()
        for producer in runtime.get(row['aliases'][role], {}).get('producers') or []:
            if isinstance(producer, dict):
                actual.update(video_sdp_signatures(producer.get('sdp')))
        matches = any(a == b and (x is None or y is None or x == y)
                      for a, x in expected for b, y in actual) if expected and actual else None
        print('frigate-reader-recovery: ' + json.dumps({
            'event': 'reader_video_parameters', 'camera_uuid': row['camera_uuid'],
            'role': role, 'expected_count': len(expected), 'actual_count': len(actual),
            'matches': matches,
        }, sort_keys=True), flush=True)
        # Missing extradata is not a mismatch. When both sides publish SPS/PPS
        # (or VPS), stale cached codec parameters must not be called healthy.
        if matches is False:
            return False
    return True


def _recording_verification(repository, target, row, epoch):
    now = time.time()
    verification = row.get('reader_recording_verification')
    if (verification and not row.get('capture_resume_pending')
            and not row.get('source_recovery_pending') and not row.get('reader_recovery')
            and verification.get('epoch') == digest([
                row.get('relay_runtime_revision'), row.get('relay_address_revision'),
                row.get('relay_source_revisions')])):
        # An older build opened this window while learning its first producer,
        # then acknowledged that same producer without clearing the window.
        # It is an already-acknowledged baseline, not an active recovery budget.
        verification = None
    if not verification or verification.get('epoch') != epoch:
        verification = {'epoch': epoch, 'since': now,
                        'deadline': (verification or {}).get('deadline', now + READER_RECORDING_VERIFY_SECONDS)}
        row['reader_recording_verification'] = verification
        ImportStore(repository).save_link(target.target_id, row['key'], row)
        print('frigate-reader-recovery: ' + json.dumps({
            'event': 'recording_window_observed', 'camera_uuid': row['camera_uuid'],
            'since': verification['since'], 'deadline': verification['deadline'],
        }, sort_keys=True), flush=True)
    return verification


def _recording_epoch(camera, runtime_revision, address_revision):
    # Recovery itself can reconnect a producer. That transport identity must
    # not move the recording floor past already-fresh output on every cycle.
    # A real relay/address or observed format change still invalidates old media.
    formats = [(stream['stream_uuid'], stream.get('video_codec') or stream.get('encoding'),
                stream.get('probed_width') or stream.get('width'),
                stream.get('probed_height') or stream.get('height'))
               for stream in sorted(camera['streams'], key=lambda item: item['stream_uuid'])
               if stream.get('roles')]
    return digest([runtime_revision, address_revision, formats])


def _address_capture_ready(repository, target, client, row, revision):
    if revision is None or revision == row.get('relay_address_revision'):
        return True
    observed = row.get('address_capture_verification')
    if not observed or observed.get('revision') != revision:
        # Keep this recorder epoch across control-process replacements, format
        # observations and exhausted retry budgets. Only a real recorder restart
        # can prove that it has recreated capture without our targeted refresh.
        row['address_capture_verification'] = {
            'revision': revision, 'started_before': client.service_started_at()}
        ImportStore(repository).save_link(target.target_id, row['key'], row)
        return False
    if client.service_started_at() <= observed['started_before'] + 2:
        return False
    changed = False
    if 'restart_observed_at' not in observed:
        observed['restart_observed_at'] = time.time()
        changed = True
        print('frigate-reader-recovery: ' + json.dumps({
            'event': 'address_capture_restart_observed', 'camera_uuid': row['camera_uuid'],
        }, sort_keys=True), flush=True)
    verification = row.get('reader_recording_verification')
    if verification and verification['since'] < observed['restart_observed_at']:
        # Require output after observing the new recorder, never an old-format
        # segment from before the operator action. Preserve the original budget.
        verification['since'] = observed['restart_observed_at']
        changed = True
    if changed:
        ImportStore(repository).save_link(target.target_id, row['key'], row)
    return True


def _recording_output_state(repository, target, client, row, epoch):
    camera = client.config().get('cameras', {}).get(row['key'], {})
    record = camera.get('record', {})
    if not record.get('enabled', True):
        return 'ready'
    now = time.time()
    verification = _recording_verification(repository, target, row, epoch)
    # Camera FPS and go2rtc bytes can stay healthy while record FFmpeg is
    # stuck on a previous RTP timeline. Require a complete segment started
    # after the observed revision; old buffered segments cannot acknowledge it.
    for segment in client.recordings_since(row['key'], verification['since']):
        try:
            start, end = float(segment['start_time']), float(segment['end_time'])
            size = float(segment.get('segment_size') or 0)
        except (KeyError, TypeError, ValueError):
            continue
        if (all(math.isfinite(value) for value in (start, end, size))
                and start >= verification['since'] and end - start >= 2
                and end <= now + 5 and size >= 0):
            # Frigate reports rounded MiB; a small valid segment can have size 0.
            print('frigate-reader-recovery: ' + json.dumps({
                'event': 'recording_verified', 'camera_uuid': row['camera_uuid'],
                'since': verification['since'], 'segment_start': start, 'segment_end': end,
            }, sort_keys=True), flush=True)
            return 'ready'
    continuous = (float(record.get('continuous', {}).get('days') or 0) > 0
                  or (float(record.get('retain', {}).get('days') or 0) > 0
                      and record.get('retain', {}).get('mode', 'all') == 'all'))
    # Quiet motion/event-only cameras need not retain a segment. Keep the
    # revision unacknowledged until output exists, without pausing a healthy feed.
    if not continuous or now < verification['deadline']:
        return 'waiting'
    return 'stalled'


def _ack_source_recovery(repository, client, row, camera):
    # Our own pause may close the last upstream consumer and create another
    # connection. Acknowledge only after readers have resumed on that connection.
    revision = _camera_source_revisions(client, row, camera,
        source_connection_revisions(repository.managed_stream_runtime_sources()))
    if revision is not None:
        row['relay_source_revisions'] = revision
    row.pop('source_recovery_pending', None)
    row.pop('reader_recording_verification', None)
    row.pop('address_capture_verification', None)


def _relay_runtime_revision(repository):
    # A control-process restart and a shared relay child restart each invalidate
    # every imported consumer, including cameras whose address stayed unchanged.
    return RELAY_RUNTIME_REVISION + ":" + (repository.latest_relay_runtime_revision() or "initial")


def _sync_imported_endpoints(repository, target, client, links, selected, inventory, host_resolver):
    """Refresh owned endpoints for every peer before any blocking reader recovery."""
    store = ImportStore(repository)
    raw = client.raw_config()
    raw_hash = digest(raw)
    # A source save may have completed before the process lost its reply. Only
    # the exact journaled result of our own edit can advance a restart guard.
    for key, row in links.items():
        pending = row.get('target_restart')
        if pending and pending.get('source_update_hash') == raw_hash:
            pending['raw_hash'] = raw_hash
            pending.pop('source_update_hash', None)
            store.save_link(target.target_id, key, row)
    planned = {}
    menus = {}
    updates = {}
    for key, row in links.items():
        if row.get('state') != 'active' or row['camera_uuid'] not in selected:
            continue
        try:
            camera = _camera(repository, row['camera_uuid'])
            if not camera['enabled']:
                continue
            saved_target = repository.frigate_target(target.target_id) or {}
            mode = saved_target.get('address_mode') or 'lan'
            host = host_resolver(mode) if host_resolver else _target_host(repository, target, inventory)
            managed, desired = build_managed(repository, row, host, saved_target.get('audio_mode', 'preserve'))
        except FrigateApiError as exc:
            repository.set_frigate_selection_error(target.target_id, row['camera_uuid'], exc.code)
            continue
        saved = raw.get('cameras', {}).get(key, {})
        current = saved.get('live', {}).get('streams', {})
        owned = row['managed_camera'].get('live', {}).get('streams', {})
        menu = managed.get('live', {}).get('streams')
        change_menu = (menu and menu != owned and saved.get('enabled', True)
                       and list(current.items()) in (list(owned.items()), list(menu.items())))
        new_aliases = desired.keys() - row['managed_streams'].keys()
        retry_menu = menu and list(current.items()) == list(menu.items())
        if new_aliases and (not (change_menu or retry_menu) or any(
                raw.get('go2rtc', {}).get('streams', {}).get(a) not in (None, desired[a]) for a in new_aliases)):
            continue
        if desired == row['managed_streams'] and not change_menu:
            continue
        if (raw.get('cameras', {}).get(key, {}).get('ffmpeg', {}).get('inputs')
                != row['managed_camera'].get('ffmpeg', {}).get('inputs')
                or any(raw.get('go2rtc', {}).get('streams', {}).get(alias) not in (old, desired.get(alias))
                       for alias, old in row['managed_streams'].items())):
            repository.set_frigate_selection_error(target.target_id, row['camera_uuid'], 'import_source_conflict')
            continue
        if change_menu:
            menus[key] = menu
        if desired != row['managed_streams']:
            planned[key] = desired
            updates.update({a: v for a, v in desired.items() if row['managed_streams'].get(a) != v})
    if not updates and not menus:
        return
    expected = copy.deepcopy(raw)
    payload = {}
    if updates:
        expected.setdefault('go2rtc', {}).setdefault('streams', {}).update(updates)
        payload['go2rtc'] = {'streams': updates}
    for key, menu in menus.items():
        live = expected['cameras'][key].setdefault('live', {})
        patch = live_patch(live.get('streams', {}), menu)
        live['streams'] = menu
        payload.setdefault('cameras', {})[key] = {'live': {'streams': patch}}
    expected_hash = digest(expected)
    # Persist a narrow write intent before changing disk config. Existing
    # unrelated drift must never be folded into a restart's ownership guard.
    for key, row in links.items():
        pending = row.get('target_restart')
        if pending and pending['raw_hash'] == raw_hash:
            pending['source_update_hash'] = expected_hash
            store.save_link(target.target_id, key, row)
    if expected != raw:
        client.set_config(payload)
    verified = client.raw_config()
    if digest(verified) != expected_hash or any(
            list(verified['cameras'][key]['live']['streams'].items()) != list(menu.items())
            for key, menu in menus.items()):
        raise FrigateApiError('import_source_conflict')
    for key, menu in menus.items():
        row = links[key]
        row['managed_camera'].setdefault('live', {})['streams'] = menu
        store.save_link(target.target_id, key, row)
    for key, row in links.items():
        pending = row.get('target_restart')
        if pending and pending.get('source_update_hash') == expected_hash:
            pending['raw_hash'] = expected_hash
            pending.pop('source_update_hash', None)
            store.save_link(target.target_id, key, row)
    for key, desired in planned.items():
        row = links[key]
        try:
            for alias, values in desired.items():
                if alias in row['managed_streams'] and row['managed_streams'][alias] == values:
                    continue
                client.set_runtime_stream(alias, values[0])
        except FrigateApiError as exc:
            # Keep old ownership metadata so the next cycle retries every
            # runtime alias, even when the disk save already succeeded.
            repository.set_frigate_selection_error(target.target_id, row['camera_uuid'], exc.code)
            continue
        old_hosts = {urllib.parse.urlsplit(u.removeprefix('ffmpeg:')).hostname
                     for values in row['managed_streams'].values() for u in values}
        new_hosts = {urllib.parse.urlsplit(u.removeprefix('ffmpeg:')).hostname
                     for values in desired.values() for u in values}
        mosaic_alias = row['aliases']['record'] + '_mosaic'
        if mosaic_alias in desired:
            row['aliases']['mosaic'] = mosaic_alias
        row['managed_streams'] = desired
        if old_hosts != new_hosts:
            row.pop('relay_runtime_revision', None)
        store.save_link(target.target_id, key, row)


def sync_imported(repository, target, inventory=None, client=None, host_resolver=None):
    """Reconcile only managed source fields; never regenerate operator settings."""
    client = client or FrigateClient(target)
    runtime_revision = _relay_runtime_revision(repository)
    source_revisions = source_connection_revisions(repository.managed_stream_runtime_sources())
    def reader_ready(row, camera):
        media_ready = _reader_media_ready(client, row)
        source_observed = _camera_source_revisions(client, row, camera, source_revisions) is not None
        video_matches = (_reader_video_matches(client, row, camera, source_revisions)
                         if media_ready and source_observed else None)
        if not (media_ready and source_observed and video_matches):
            print('frigate-reader-recovery: ' + json.dumps({
                'event': 'reader_verification_pending', 'camera_uuid': row['camera_uuid'],
                'media_ready': media_ready, 'source_observed': source_observed,
                'video_matches': video_matches,
            }, sort_keys=True), flush=True)
        return bool(media_ready and source_observed and video_matches)
    store = ImportStore(repository)
    selected = set(repository.selected_frigate_camera_uuids(target.target_id))
    links = store.links(target.target_id)
    try:
        _sync_imported_endpoints(repository, target, client, links, selected, inventory, host_resolver)
    except FrigateApiError as exc:
        for row in links.values():
            if row.get('state') == 'active' and row['camera_uuid'] in selected:
                repository.set_frigate_selection_error(target.target_id, row['camera_uuid'], exc.code)
        return {row['camera_uuid'] for row in links.values()}
    cursors = getattr(repository, '_import_recovery_after', {})
    repository._import_recovery_after = cursors
    ordered = list(links.items())
    previous = cursors.get(target.target_id)
    if previous in links:
        offset = list(links).index(previous) + 1
        ordered = ordered[offset:] + ordered[:offset]
    # A recorder-wide restart is shared state. Finish accepted restarts before
    # allowing any new camera recovery to dispatch another one. Endpoint work
    # above remains independent, including while restart verification fails.
    restarting = {key for key, row in links.items() if row.get('target_restart')}
    for key, row in ordered:
        if restarting and key not in restarting:
            continue
        if row.get('state') != 'active' or row['camera_uuid'] not in selected:
            continue
        try:
            camera = _camera(repository, row['camera_uuid'])
            if not camera['enabled']:
                continue
            saved_target = repository.frigate_target(target.target_id) or {}
            mode = saved_target.get('address_mode') or 'lan'
            host = host_resolver(mode) if host_resolver else _target_host(repository, target, inventory)
            _, desired_streams = build_managed(repository, row, host, saved_target.get('audio_mode', 'preserve'))
            raw = client.raw_config()
            revision = repository.latest_camera_address_revision(row["camera_uuid"])
            source_revision = _camera_source_revisions(client, row, camera, source_revisions)
            recording_epoch = _recording_epoch(camera, runtime_revision, revision)
            # Journal the recorder before waiting for upstream observations.
            # An operator can restart it during that grace period, prompted by
            # another camera; a later sample must not adopt the new epoch as old.
            # Owned resumes and already-accepted restarts must finish even if
            # recorder statistics are not ready to supply an epoch yet.
            address_capture_ready = (True if row.get("target_restart") or row.get("capture_resume_pending") else
                _address_capture_ready(repository, target, client, row, revision))
            if (row.get('capture_resume_pending')
                    or revision != row.get('relay_address_revision')
                    or runtime_revision != row.get('relay_runtime_revision')
                    or (source_revision is not None
                        and row.get('relay_source_revisions') is not None
                        and source_revision != row.get('relay_source_revisions'))):
                # Start at observation, including while an owned pause is
                # pending. Output created during operator recovery is already
                # fresh for this revision; do not discard it on the next cycle.
                verification = _recording_verification(repository, target, row, recording_epoch)
                if (source_revision is None and not row.get('capture_resume_pending')
                        and not row.get('target_restart')
                        and not row.get('reader_recovery', {}).get('blocked')
                        and time.time() < verification['deadline']):
                    # A brief observation gap is not proof that capture is
                    # stuck. Allow the existing verification window for new
                    # upstream consumers to appear before pausing any reader.
                    print('frigate-reader-recovery: ' + json.dumps({
                        'event': 'source_observation_waiting', 'camera_uuid': row['camera_uuid'],
                        'deadline': verification['deadline'],
                    }, sort_keys=True), flush=True)
                    continue
            if row.get("target_restart"):
                _restart_imported_target(repository, target, client, links, row)
                break
            if row.get("reader_recovery", {}).get("blocked") and not row.get("capture_resume_pending"):
                if address_capture_ready and reader_ready(row, camera):
                    output = _recording_output_state(repository, target, client, row, recording_epoch)
                    if output == 'waiting':
                        continue
                    if output != 'ready':
                        raise FrigateApiError("manual_restart_required")
                    _ack_source_recovery(repository, client, row, camera)
                    row["relay_address_revision"] = revision
                    row["relay_runtime_revision"] = runtime_revision
                    store.save_link(target.target_id, key, row)
                    repository.set_frigate_selection_error(target.target_id, row['camera_uuid'], None)
                    continue
                raise FrigateApiError("manual_restart_required")
            if row.get("capture_resume_pending"):
                # Recover a crash or ambiguous reply after our own runtime pause.
                # Resume before any new refresh, even if source ownership changed.
                if (raw.get("cameras", {}).get(key, {}).get("enabled", True)
                        and not client.config().get("cameras", {}).get(key, {}).get("enabled", True)):
                    budget = row.setdefault("reader_recovery", {})
                    if budget.get("resume_attempts", 0) >= READER_RECOVERY_MAX_ATTEMPTS:
                        raise FrigateApiError("manual_restart_required")
                    if time.time() < budget.get("resume_retry_after", 0):
                        raise FrigateApiError("reader_recovery_cooldown")
                    budget.update(resume_attempts=budget.get("resume_attempts", 0) + 1,
                                  resume_retry_after=time.time() + READER_RECOVERY_COOLDOWN_SECONDS)
                    store.save_link(target.target_id, key, row)
                    try:
                        client.set_runtime_camera_enabled(key, True)
                    except FrigateApiError:
                        _restart_imported_target(repository, target, client, links, row, reason='pending_runtime_resume_failed')
                        break
                row.pop("capture_resume_pending", None)
                store.save_link(target.target_id, key, row)
                continue
            # Replacing FFmpeg inputs outside CamAdmiral needs operator review.
            if raw.get('cameras', {}).get(key, {}).get('ffmpeg', {}).get('inputs') != row['managed_camera'].get('ffmpeg', {}).get('inputs'):
                repository.set_frigate_selection_error(target.target_id, row['camera_uuid'], 'import_source_conflict')
                continue
            configured = raw.get('go2rtc', {}).get('streams', {})
            if any(configured.get(alias) not in (old, desired_streams.get(alias)) for alias, old in row['managed_streams'].items()):
                repository.set_frigate_selection_error(target.target_id, row['camera_uuid'], 'import_source_conflict')
                continue
            if desired_streams != row['managed_streams']:
                # Endpoint maintenance already attempted this peer. Leave a
                # failed runtime update pending instead of retrying it inline
                # and coupling it back to reader recovery.
                continue
            previous_sources = row.get('relay_source_revisions')
            source_changed = (source_revision is not None and previous_sources is not None
                              and source_revision != previous_sources)
            address_changed = revision is not None and revision != row.get("relay_address_revision")
            configuration_changed = (address_changed
                                     or row.get("relay_runtime_revision") != runtime_revision)
            pending = row.get('source_recovery_pending')
            if pending and pending.get('epoch') != RELAY_RUNTIME_REVISION:
                row.pop('source_recovery_pending', None)
                pending = None
            if pending and not configuration_changed:
                if reader_ready(row, camera):
                    output = _recording_output_state(repository, target, client, row, recording_epoch)
                    if output == 'ready':
                        _ack_source_recovery(repository, client, row, camera)
                        store.save_link(target.target_id, key, row)
                        repository.set_frigate_selection_error(target.target_id, row['camera_uuid'], None)
                    elif output == 'stalled':
                        _restart_imported_target(repository, target, client, links, row, reason='recording_verification_timeout')
                elif (time.monotonic() - pending['started'] >= 90
                      and not _known_offline_required_roles(camera)
                      and _relay_video_ready(repository, client, row, camera)):
                    _restart_imported_target(repository, target, client, links, row, reason='reader_verification_timeout')
                    break
                # Let healthy peers recover while this camera initializes.
                continue
            if configuration_changed or source_changed:
                # New relay SDP and fresh segment timestamps do not prove that
                # an existing record FFmpeg discarded its old codec metadata.
                # Recreate capture once for a committed physical address move.
                # A plain transport/control reconnect retains the healthy path.
                if address_capture_ready and reader_ready(row, camera):
                    output = _recording_output_state(repository, target, client, row, recording_epoch)
                    if output == 'ready':
                        _ack_source_recovery(repository, client, row, camera)
                        row["relay_address_revision"] = revision
                        row["relay_runtime_revision"] = runtime_revision
                        store.save_link(target.target_id, key, row)
                        repository.set_frigate_selection_error(target.target_id, row['camera_uuid'], None)
                        continue
                    if output == 'waiting':
                        continue
                if _known_offline_required_roles(camera):
                    # Known source outages are not evidence of stuck capture.
                    # Leave the revision pending until ordinary health recovers.
                    continue
                if not client.config().get("cameras", {}).get(key, {}).get("enabled", True):
                    continue
                if not _relay_video_ready(repository, client, row, camera):
                    continue
                # Runtime pause stops both record and detect FFmpeg consumers.
                # Replacing go2rtc aliases alone leaves active consumers orphaned.
                if address_changed:
                    print('frigate-reader-recovery: ' + json.dumps({
                        'event': 'address_capture_refresh', 'camera_uuid': row['camera_uuid'],
                    }, sort_keys=True), flush=True)
                if _refresh_capture(repository, target, client, links, row):
                    break
                row.pop('reader_recording_verification', None)
                row['source_recovery_pending'] = {'epoch': RELAY_RUNTIME_REVISION, 'started': time.monotonic()}
                if (reader_ready(row, camera)
                        and _recording_output_state(repository, target, client, row, recording_epoch) == 'ready'):
                    _ack_source_recovery(repository, client, row, camera)
                source_revision = None
                row["relay_address_revision"] = revision
                row["relay_runtime_revision"] = runtime_revision
                store.save_link(target.target_id, key, row)
            if source_revision is not None and source_revision != row.get('relay_source_revisions'):
                row['relay_source_revisions'] = source_revision
                if previous_sources is None and not configuration_changed and not pending:
                    # Learning the first connection is a baseline, not a failed
                    # recovery whose deadline should constrain a future move.
                    row.pop('reader_recording_verification', None)
                store.save_link(target.target_id, key, row)
            repository.set_frigate_selection_error(target.target_id, row['camera_uuid'], None)
        except FrigateApiError as exc:
            print("frigate: imported reader recovery deferred (" + exc.code + ")", flush=True)
            repository.set_frigate_selection_error(target.target_id, row["camera_uuid"], exc.code)
            if row.get("target_restart"):
                break
        finally:
            cursors[target.target_id] = key
    return {row['camera_uuid'] for row in links.values()}
