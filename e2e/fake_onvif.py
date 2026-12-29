from __future__ import annotations

import http.server
import json
import os
import signal
import socket
import subprocess
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape


ADDRESS = os.environ.get("ONVIF_ADDRESS", "172.30.0.13")
CAMERA_UUID = os.environ.get("ONVIF_UUID", "synthetic-onvif-camera")
CAMERA_NAME = os.environ.get("ONVIF_NAME", "Synthetic ONVIF")
MEDIA_CONFIG = os.environ.get("ONVIF_MEDIA_CONFIG", "/e2e/camera-onvif.yaml")
MAIN_WIDTH = int(os.environ.get("ONVIF_MAIN_WIDTH", "1280"))
MAIN_HEIGHT = int(os.environ.get("ONVIF_MAIN_HEIGHT", "720"))
MAIN_FPS = int(os.environ.get("ONVIF_MAIN_FPS", "10"))
SUB_WIDTH = int(os.environ.get("ONVIF_SUB_WIDTH", "640"))
SUB_HEIGHT = int(os.environ.get("ONVIF_SUB_HEIGHT", "360"))
SUB_FPS = int(os.environ.get("ONVIF_SUB_FPS", "5"))
ONVIF_MULTICAST_GROUP = "239.255.255.250"
DEVICE_URL = f"http://{ADDRESS}:8080/onvif/device_service"
MEDIA_URL = f"http://{ADDRESS}:8080/onvif/media_service"
SOAP_START = '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"'


def envelope(namespaces: str, body: str) -> bytes:
    return f'<?xml version="1.0"?>{SOAP_START} {namespaces}><s:Body>{body}</s:Body></s:Envelope>'.encode()


PTZ = "http://www.onvif.org/ver20/ptz/wsdl"
SCHEMA = "http://www.onvif.org/ver10/schema"
PTZ_PATH = "/onvif/ptz_service"
PTZ_ENABLED = os.environ.get("ONVIF_PTZ") == "1"
PTZ_SERVICE = (
    f'<tds:Service><tds:Namespace>{PTZ}</tds:Namespace>'
    f'<tds:XAddr>http://{ADDRESS}:8080/onvif/advertised_ptz</tds:XAddr></tds:Service>'
    if PTZ_ENABLED else ""
)
PTZ_LINK = '<tt:PTZConfiguration token="head"/>' if PTZ_ENABLED else ""
SERVICES = envelope(
    'xmlns:tds="http://www.onvif.org/ver10/device/wsdl"',
    '<tds:GetServicesResponse><tds:Service><tds:Namespace>http://www.onvif.org/ver10/media/wsdl</tds:Namespace>'
    f'<tds:XAddr>{MEDIA_URL}</tds:XAddr></tds:Service>{PTZ_SERVICE}</tds:GetServicesResponse>',
)
EXTRA_PROFILE = (
    '<trt:Profiles token="aux"><tt:Name>Auxiliary</tt:Name>'
    '<tt:VideoSourceConfiguration><tt:SourceToken>sensor</tt:SourceToken></tt:VideoSourceConfiguration>'
    '<tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding>'
    '<tt:Resolution><tt:Width>800</tt:Width><tt:Height>450</tt:Height></tt:Resolution>'
    '<tt:RateControl><tt:FrameRateLimit>6</tt:FrameRateLimit></tt:RateControl>'
    '</tt:VideoEncoderConfiguration></trt:Profiles>'
    if os.environ.get("ONVIF_EXTRA_PROFILE") == "1" else ""
)
PROFILES = envelope(
    'xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"',
    '<trt:GetProfilesResponse>'
    '<trt:Profiles token="main"><tt:Name>Main stream</tt:Name>'
    '<tt:VideoSourceConfiguration><tt:SourceToken>sensor</tt:SourceToken></tt:VideoSourceConfiguration>'
    '<tt:VideoEncoderConfiguration>'
    f'<tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>{MAIN_WIDTH}</tt:Width><tt:Height>{MAIN_HEIGHT}</tt:Height></tt:Resolution>'
    f'<tt:RateControl><tt:FrameRateLimit>{MAIN_FPS}</tt:FrameRateLimit><tt:BitrateLimit>2048</tt:BitrateLimit></tt:RateControl>'
    f'</tt:VideoEncoderConfiguration>{PTZ_LINK}</trt:Profiles>'
    '<trt:Profiles token="sub"><tt:Name>Sub stream</tt:Name>'
    '<tt:VideoSourceConfiguration><tt:SourceToken>sensor</tt:SourceToken></tt:VideoSourceConfiguration>'
    '<tt:VideoEncoderConfiguration>'
    f'<tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>{SUB_WIDTH}</tt:Width><tt:Height>{SUB_HEIGHT}</tt:Height></tt:Resolution>'
    f'<tt:RateControl><tt:FrameRateLimit>{SUB_FPS}</tt:FrameRateLimit><tt:BitrateLimit>512</tt:BitrateLimit></tt:RateControl>'
    f'</tt:VideoEncoderConfiguration></trt:Profiles>{EXTRA_PROFILE}</trt:GetProfilesResponse>',
)


class VirtualHead:
    """Integrate velocity until Stop or the camera-side movement deadline."""

    def __init__(self):
        self.online = True
        self.position = [0.0] * 3
        self.velocity = [0.0] * 3
        self.updated = self.deadline = time.monotonic()
        self.presets = {}
        self.events = []
        self.dropped = 0

    def advance(self):
        now = time.monotonic()
        elapsed = max(0, min(now, self.deadline) - self.updated)
        self.position = [p + v * elapsed for p, v in zip(self.position, self.velocity)]
        self.updated = now
        if now >= self.deadline and any(self.velocity):
            self.velocity = [0.0] * 3
            self.events.append("Timeout")

    def command(self, payload):
        self.advance()
        body = ET.fromstring(payload).find("{http://www.w3.org/2003/05/soap-envelope}Body")
        if body is None or len(body) != 1 or not body[0].tag.startswith(f"{{{PTZ}}}"):
            raise ValueError("Expected a PTZ operation")
        command = body[0]
        op = command.tag.split("}")[1]
        if op not in ("GetNodes", "GetConfigurations") and command.findtext(f"{{{PTZ}}}ProfileToken") != "main":
            raise ValueError("Wrong profile")
        content = ""
        if op == "GetConfigurations":
            content = '<p:PTZConfiguration token="head"><tt:NodeToken>motor</tt:NodeToken></p:PTZConfiguration>'
        elif op == "GetNodes":
            content = (
                '<p:PTZNode token="motor"><tt:SupportedPTZSpaces>'
                '<tt:ContinuousPanTiltVelocitySpace/><tt:ContinuousZoomVelocitySpace/>'
                '</tt:SupportedPTZSpaces><tt:MaximumNumberOfPresets>8</tt:MaximumNumberOfPresets></p:PTZNode>'
            )
        elif op == "ContinuousMove":
            velocity = command.find(f"{{{PTZ}}}Velocity")
            if velocity is None or command.findtext(f"{{{PTZ}}}Timeout") != "PT2S":
                raise ValueError("Expected bounded movement")
            pan, zoom = (velocity.find(f"{{{SCHEMA}}}{axis}") for axis in ("PanTilt", "Zoom"))
            if pan is None or zoom is None:
                raise ValueError("Missing axes")
            self.velocity = [float(pan.attrib["x"]), float(pan.attrib["y"]), float(zoom.attrib["x"])]
            self.deadline = self.updated + 2
        elif op == "Stop":
            if any(command.findtext(f"{{{PTZ}}}{axis}") != "true" for axis in ("PanTilt", "Zoom")):
                raise ValueError("Expected both axes stopped")
            self.velocity = [0.0] * 3
        elif op == "GetPresets":
            content = "".join(
                f'<p:Preset token="{token}"><tt:Name>{escape(item["name"])}</tt:Name></p:Preset>'
                for token, item in self.presets.items()
            )
        elif op == "SetPreset":
            name = command.findtext(f"{{{PTZ}}}PresetName")
            if not name or command.find(f"{{{PTZ}}}PresetToken") is not None or len(self.presets) >= 8:
                raise ValueError("Invalid new preset")
            token = f"slot-{len(self.presets) + 1}"
            self.presets[token] = {"name": name, "position": self.position.copy()}
            content = f"<p:PresetToken>{token}</p:PresetToken>"
        elif op == "GotoPreset":
            token = command.findtext(f"{{{PTZ}}}PresetToken")
            self.position = self.presets[token]["position"].copy()
            self.velocity = [0.0] * 3
        else:
            raise ValueError("Unknown PTZ operation")
        self.events.append(op)
        return envelope(f'xmlns:p="{PTZ}" xmlns:tt="{SCHEMA}"', f"<p:{op}Response>{content}</p:{op}Response>")


head = VirtualHead()
lock = threading.Lock()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if not PTZ_ENABLED or self.path != "/fixture/state":
            self.send_error(404)
            return
        with lock:
            head.advance()
            data = json.dumps(vars(head)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        payload = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if PTZ_ENABLED:
            with lock:
                if self.path in ("/fixture/offline", "/fixture/online"):
                    head.online = self.path == "/fixture/online"
                    self.send_response(204)
                    self.end_headers()
                    return
                if not head.online:
                    head.dropped += 1
                    self.close_connection = True
                    return
        if PTZ_ENABLED and self.path == PTZ_PATH:
            try:
                with lock:
                    response = head.command(payload)
            except (ValueError, KeyError, ET.ParseError):
                self.send_error(400)
                return
        elif PTZ_ENABLED and self.path == "/onvif/advertised_ptz":
            # A broken advertised URL answers with HTTP 200 and unrelated SOAP.
            # Only the guessed PTZ_PATH can control the motor.
            response = SERVICES
        elif b"GetServices" in payload:
            response = SERVICES
        elif b"GetProfiles" in payload:
            response = PROFILES
        elif b"GetStreamUri" in payload:
            token = "sub" if b">sub<" in payload else "main"
            if EXTRA_PROFILE and b">aux<" in payload:
                token = "aux"
            response = envelope(
                'xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"',
                f'<trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>rtsp://{ADDRESS}:8554/{token}</tt:Uri>'
                '</trt:MediaUri></trt:GetStreamUriResponse>',
            )
        else:
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/soap+xml")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, _format: str, *_args: object) -> None:
        return


def discovery_responder(stop: threading.Event) -> None:
    response = envelope(
        'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"',
        f'<d:ProbeMatches><d:ProbeMatch><a:EndpointReference><a:Address>urn:uuid:{CAMERA_UUID}</a:Address>'
        '</a:EndpointReference><d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>'
        f'<d:Scopes>onvif://www.onvif.org/name/{urllib.parse.quote(CAMERA_NAME)} onvif://www.onvif.org/hardware/LabCam</d:Scopes>'
        f'<d:XAddrs>{DEVICE_URL}</d:XAddrs></d:ProbeMatch></d:ProbeMatches>',
    )
    typed_only = os.environ.get("ONVIF_TYPED_UNICAST_ONLY") == "1"
    fault = envelope(
        'xmlns:ter="http://www.onvif.org/ver10/error"',
        '<s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode>'
        '<s:Value>ter:InvalidArgVal</s:Value></s:Subcode></s:Code>'
        '<s:Reason><s:Text xml:lang="en">Missing device type</s:Text></s:Reason></s:Fault>',
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Bind only the unicast address to simulate unavailable multicast.
        server.bind((ADDRESS if typed_only else "0.0.0.0", 3702))
        if not typed_only:
            server.setsockopt(
                socket.IPPROTO_IP,
                socket.IP_ADD_MEMBERSHIP,
                socket.inet_aton(ONVIF_MULTICAST_GROUP) + socket.inet_aton(ADDRESS),
            )
        server.settimeout(0.5)
        while not stop.is_set():
            try:
                _request, sender = server.recvfrom(65535)
            except socket.timeout:
                continue
            if typed_only:
                try:
                    types = ET.fromstring(_request).findtext(".//{*}Probe/{*}Types", "").split()
                except ET.ParseError:
                    continue
                if not {"dn:NetworkVideoTransmitter", "tds:Device"}.intersection(types):
                    server.sendto(fault, sender)
                    continue
            server.sendto(response, sender)


def main() -> int:
    stop = threading.Event()
    media = subprocess.Popen(["/usr/local/bin/go2rtc", "-config", MEDIA_CONFIG])
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
    threading.Thread(target=discovery_responder, args=(stop,), daemon=True).start()
    signal.signal(
        signal.SIGTERM,
        lambda *_args: threading.Thread(target=server.shutdown, daemon=True).start(),
    )
    try:
        server.serve_forever()
    finally:
        stop.set()
        media.terminate()
        media.wait(timeout=5)
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
