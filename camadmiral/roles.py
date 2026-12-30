from __future__ import annotations

from typing import Any


def _pixels(profile: dict[str, Any]) -> int:
    return int(profile.get("width") or 0) * int(profile.get("height") or 0)


def _quality(profile: dict[str, Any]) -> tuple[int, int, float]:
    return (_pixels(profile), int(profile.get("bitrate_kbps") or 0), float(profile.get("fps") or 0))


def low_profiles(profiles: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Prefer small decodable H.264 feeds, including non-square-pixel video."""
    return sorted((p for p in profiles if p.get("uri") and p.get("token")
                   and str(p.get("encoding") or "").upper() in {"H264", "H.264", "AVC"}
                   and _pixels(p) >= 320 * 180), key=_quality)


def select_stream_roles(profiles: list[dict[str, Any]]) -> dict[str, str]:
    usable = [profile for profile in profiles if profile.get("uri") and profile.get("token")]
    if not usable:
        return {}
    recording = max(usable, key=_quality)
    detection_candidates = low_profiles(usable)
    detection = min(detection_candidates or usable, key=_quality)
    return {
        "record": str(recording["token"]),
        "detect": str(detection["token"]),
    }

