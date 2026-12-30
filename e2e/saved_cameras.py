"""Exercise the dashboard and discovery handler against a temporary adoption database."""
import json
import tempfile
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from camadmiral import app
from camadmiral.media import ProbeResult
from camadmiral.storage import CameraRepository


def exercise(browser, directory):
    repository = CameraRepository(directory / "cameras.db", b"k" * 32)
    repository.migrate()
    scan = directory / "scan.json"
    candidates = []
    for index, name in enumerate(("Active", "Unreachable", "Paused", "Direct"), 1):
        address = f"192.0.2.{index}"
        candidate = {
            "candidate_uuid": f"candidate-{index}", "display_name": name,
            "ip": address, "status": "online",
        }
        candidates.append(candidate)
        adoption = repository.adopt(
            candidate, "operator", "synthetic-secret",
            [{"token": "main", "name": "Main", "uri": f"rtsp://{address}/main"}],
            {"record": "main", "detect": "main"},
            camera_origin="direct" if name == "Direct" else "discovery",
        )
        for _ in range(3 if name == "Unreachable" else 1):
            repository.record_probe_results({
                adoption["roles"]["record"]: ProbeResult("failed" if name == "Unreachable" else "ready", 10)
            })
        if name == "Paused":
            repository.set_camera_enabled(adoption["camera_uuid"], False)
    before = repository.adoption_map()
    page = browser.new_page(viewport={"width": 1280, "height": 960})

    def serve(route):
        path = urlsplit(route.request.url).path
        if path == "/":
            route.fulfill(path=app.index().path, content_type="text/html")
        elif path == "/internal/discovery":
            route.fulfill(body=app.discovery_state().body, content_type="application/json")
        else:
            route.fulfill(status=404)

    page.route("**/*", serve)
    with patch.object(app, "_repository", return_value=repository), patch.object(app, "SCAN_STATE", scan):
        for generation, scanned in enumerate(([], candidates[:2], [])):
            scan.write_text(json.dumps({
                "status": "complete", "scan_id": str(generation), "devices": scanned,
            }))
            if generation == 0:
                page.goto("http://synthetic.invalid")
            else:
                page.evaluate("refresh()")
            rows = page.locator("#camera-rows tr.camera-row")
            expect(rows).to_have_count(4)
            for name, label in (("Active", "healthy"), ("Unreachable", "offline"),
                                ("Paused", "disabled"), ("Direct", "healthy")):
                row = rows.filter(has=page.get_by_text(name, exact=True))
                expect(row.locator(".device-status")).to_have_text(label)
            for key, count in (("online", 2), ("offline", 1), ("disabled", 1)):
                expect(page.locator(f"#{key}-count")).to_have_text(str(count))
                page.locator(f'[data-camera-filter="{key}"]').click()
                expect(rows).to_have_count(count)
                page.locator('[data-camera-filter="all"]').click()
            assert repository.adoption_map() == before
    page.close()


def main():
    with tempfile.TemporaryDirectory() as directory, sync_playwright() as playwright:
        browser = playwright.webkit.launch()
        exercise(browser, Path(directory))
        browser.close()
    print("Saved cameras and status filters survived scan loss and rediscovery")


if __name__ == "__main__":
    main()
