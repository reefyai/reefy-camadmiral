import io
import http.server
import threading
import urllib.error
import unittest
from unittest.mock import patch

from camadmiral import onvif_client


SERVICES = b"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
 xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
 <s:Body><tds:GetServicesResponse><tds:Service>
  <tds:Namespace>http://www.onvif.org/ver10/media/wsdl</tds:Namespace>
  <tds:XAddr>http://192.168.10.20:2020/onvif/Media</tds:XAddr>
 </tds:Service></tds:GetServicesResponse></s:Body>
</s:Envelope>"""

PROFILES = b"""<?xml version="1.0"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
 xmlns:trt="http://www.onvif.org/ver10/media/wsdl"
 xmlns:tt="http://www.onvif.org/ver10/schema">
 <env:Body><trt:GetProfilesResponse>
  <trt:Profiles token="profile_main"><tt:Name>Main stream</tt:Name>
   <tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding>
    <tt:Resolution><tt:Width>2560</tt:Width><tt:Height>1440</tt:Height></tt:Resolution>
    <tt:RateControl><tt:FrameRateLimit>20</tt:FrameRateLimit><tt:BitrateLimit>4096</tt:BitrateLimit></tt:RateControl>
   </tt:VideoEncoderConfiguration>
  </trt:Profiles>
  <trt:Profiles token="profile_sub"><tt:Name>Sub stream</tt:Name>
   <tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding>
    <tt:Resolution><tt:Width>640</tt:Width><tt:Height>360</tt:Height></tt:Resolution>
   </tt:VideoEncoderConfiguration>
  </trt:Profiles>
 </trt:GetProfilesResponse></env:Body>
</env:Envelope>"""

AUTH_FAULT = b"""<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
<s:Body><s:Fault><s:Code><s:Subcode><s:Value>ter:NotAuthorized</s:Value></s:Subcode></s:Code>
<s:Reason><s:Text>Sender not authorized</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"""


class FakeResponse:
    def __init__(self, payload: bytes, status: int = 200, headers=None):
        self.payload = payload
        self.status = status
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self) -> bytes:
        return self.payload


class FakeOpener:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.requests = []

    def open(self, request, timeout):
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        return self.response


class DigestChallengeHandler(http.server.BaseHTTPRequestHandler):
    requests = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = self.rfile.read(length)
        authorization = self.headers.get("Authorization")
        type(self).requests.append((payload, authorization))
        if not authorization:
            self.send_response(401)
            self.send_header(
                "WWW-Authenticate",
                'Digest realm="synthetic-camera", nonce="synthetic-nonce", algorithm=MD5, qop="auth"',
            )
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/soap+xml")
        self.send_header("Content-Length", str(len(SERVICES)))
        self.end_headers()
        self.wfile.write(SERVICES)

    def log_message(self, _format, *_args):
        return


def candidate() -> dict:
    return {
        "candidate_uuid": "candidate-1",
        "ip": "192.168.10.20",
        "onvif": {
            "service_urls": [
                "http://[fe80::1]/onvif/device_service",
                "http://192.168.10.20:2020/onvif/device_service",
            ]
        },
    }


class OnvifClientTests(unittest.TestCase):
    def test_real_http_digest_handler_negotiates_challenge(self) -> None:
        DigestChallengeHandler.requests = []
        try:
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DigestChallengeHandler)
        except PermissionError:
            self.skipTest("loopback listeners are unavailable in this sandbox")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = onvif_client._soap_post(
                f"http://127.0.0.1:{server.server_port}/onvif/media_service",
                "http://www.onvif.org/ver10/media/wsdl/GetProfiles",
                "<trt:GetProfiles/>",
                4,
                "operator",
                "synthetic-secret",
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        self.assertEqual(result.tag.rsplit("}", 1)[-1], "Envelope")
        self.assertEqual(len(DigestChallengeHandler.requests), 3)
        initial, digest_challenge, digest_authenticated = DigestChallengeHandler.requests
        self.assertIn(b"PasswordDigest", initial[0])
        self.assertIsNone(initial[1])
        self.assertNotIn(b"Security", digest_challenge[0])
        self.assertIsNone(digest_challenge[1])
        self.assertNotIn(b"Security", digest_authenticated[0])
        self.assertTrue(digest_authenticated[1].startswith("Digest "))

    def test_http_digest_challenge_retries_without_ws_security(self) -> None:
        challenge = {"WWW-Authenticate": 'Digest realm="camera", nonce="synthetic", qop="auth"'}
        initial_payloads = []

        def challenge_request(request, timeout):
            initial_payloads.append(request.data)
            raise urllib.error.HTTPError(
                request.full_url,
                401,
                "Unauthorized",
                challenge,
                io.BytesIO(b""),
            )

        digest_opener = FakeOpener(response=FakeResponse(SERVICES))
        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=challenge_request), patch.object(
            onvif_client,
            "_http_digest_opener",
            return_value=digest_opener,
        ) as create_digest:
            result = onvif_client._soap_post(
                "http://192.168.10.20/onvif/media_service",
                "http://www.onvif.org/ver10/media/wsdl/GetProfiles",
                "<trt:GetProfiles/>",
                4,
                "operator",
                "synthetic-secret",
            )

        self.assertEqual(result.tag.rsplit("}", 1)[-1], "Envelope")
        self.assertIn(b"PasswordDigest", initial_payloads[0])
        self.assertEqual(len(digest_opener.requests), 1)
        self.assertNotIn(b"Security", digest_opener.requests[0].data)
        self.assertNotIn(b"operator", digest_opener.requests[0].data)
        create_digest.assert_called_once_with(
            "http://192.168.10.20/onvif/media_service",
            "operator",
            "synthetic-secret",
        )

    def test_http_400_auth_fault_probes_for_digest_challenge(self) -> None:
        challenge = {"WWW-Authenticate": 'Digest realm="camera", nonce="synthetic", qop="auth"'}
        digest_challenge = urllib.error.HTTPError(
            "http://192.168.10.20/onvif/media_service",
            401,
            "Unauthorized",
            challenge,
            io.BytesIO(b""),
        )
        digest_opener = FakeOpener(response=FakeResponse(SERVICES))
        with patch.object(
            onvif_client.urllib.request,
            "urlopen",
            side_effect=[FakeResponse(AUTH_FAULT, status=400), digest_challenge],
        ) as send, patch.object(
            onvif_client,
            "_http_digest_opener",
            return_value=digest_opener,
        ) as create_digest:
            result = onvif_client._soap_post(
                "http://192.168.10.20/onvif/media_service",
                "http://www.onvif.org/ver10/media/wsdl/GetProfiles",
                "<trt:GetProfiles/>",
                4,
                "operator",
                "synthetic-secret",
            )

        self.assertEqual(result.tag.rsplit("}", 1)[-1], "Envelope")
        self.assertEqual(send.call_count, 2)
        initial_request = send.call_args_list[0].args[0]
        challenge_request = send.call_args_list[1].args[0]
        self.assertIn(b"PasswordDigest", initial_request.data)
        self.assertNotIn(b"Security", challenge_request.data)
        self.assertEqual(len(digest_opener.requests), 1)
        self.assertNotIn(b"Security", digest_opener.requests[0].data)
        create_digest.assert_called_once_with(
            "http://192.168.10.20/onvif/media_service",
            "operator",
            "synthetic-secret",
        )

    def test_rejected_http_digest_credentials_report_credentials_required(self) -> None:
        challenge = {"WWW-Authenticate": 'Digest realm="camera", nonce="synthetic", qop="auth"'}
        initial_error = urllib.error.HTTPError(
            "http://192.168.10.20/onvif/media_service",
            401,
            "Unauthorized",
            challenge,
            io.BytesIO(b""),
        )
        digest_error = urllib.error.HTTPError(
            "http://192.168.10.20/onvif/media_service",
            401,
            "Unauthorized",
            challenge,
            io.BytesIO(AUTH_FAULT),
        )
        digest_opener = FakeOpener(error=digest_error)

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=initial_error), patch.object(
            onvif_client,
            "_http_digest_opener",
            return_value=digest_opener,
        ):
            with self.assertRaises(onvif_client.OnvifInspectionError) as raised:
                onvif_client._soap_post(
                    "http://192.168.10.20/onvif/media_service",
                    "http://www.onvif.org/ver10/media/wsdl/GetProfiles",
                    "<trt:GetProfiles/>",
                    4,
                    "operator",
                    "incorrect-secret",
                )

        self.assertEqual(raised.exception.code, "credentials_required")
        self.assertEqual(len(digest_opener.requests), 1)

    def test_authenticated_request_uses_password_digest_without_plaintext_password(self) -> None:
        captured = []

        def reject(request, timeout):
            captured.append(request.data)
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, io.BytesIO(AUTH_FAULT))

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=reject):
            with self.assertRaises(onvif_client.OnvifInspectionError):
                onvif_client.inspect_onvif_candidate(candidate(), username="operator", password="synthetic-secret")

        self.assertEqual(len(captured), 1)
        self.assertIn(b"PasswordDigest", captured[0])
        self.assertIn(b"operator", captured[0])
        self.assertNotIn(b"synthetic-secret", captured[0])

    def test_inspection_parses_profiles_and_sanitizes_stream_uris(self) -> None:
        requests = []

        def respond(request, timeout):
            requests.append(request)
            body = request.data.decode("utf-8")
            if "GetServices" in body:
                return FakeResponse(SERVICES)
            if "GetProfiles" in body:
                return FakeResponse(PROFILES)
            if "profile_main" in body:
                payload = b"<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body><Uri>rtsp://user:secret@192.168.10.20:554/main?x=1&amp;y=2</Uri></s:Body></s:Envelope>"
                return FakeResponse(payload)
            payload = b"<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'><s:Body><Uri>rtsp://0.0.0.0:554/sub</Uri></s:Body></s:Envelope>"
            return FakeResponse(payload)

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=respond):
            result = onvif_client.inspect_onvif_candidate(candidate())

        self.assertEqual(result["status"], "ok")
        self.assertEqual(len(result["profiles"]), 2)
        main, sub = result["profiles"]
        self.assertEqual((main["width"], main["height"], main["fps"]), (2560, 1440, 20.0))
        self.assertEqual(main["encoding"], "H264")
        self.assertEqual(main["uri"], "rtsp://192.168.10.20:554/main?x=1&y=2")
        self.assertEqual(sub["uri"], "rtsp://192.168.10.20:554/sub")
        self.assertNotIn("secret", str(result))
        self.assertEqual(len(requests), 4)

    def test_auth_rejection_stops_after_first_request(self) -> None:
        calls = []

        def reject(request, timeout):
            calls.append(request)
            raise urllib.error.HTTPError(
                request.full_url,
                401,
                "Unauthorized",
                {},
                io.BytesIO(AUTH_FAULT),
            )

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=reject):
            with self.assertRaises(onvif_client.OnvifInspectionError) as raised:
                onvif_client.inspect_onvif_candidate(candidate())

        self.assertEqual(raised.exception.code, "credentials_required")
        self.assertEqual(len(calls), 1)

    def test_external_device_service_is_rejected(self) -> None:
        unsafe = candidate()
        unsafe["onvif"]["service_urls"] = ["http://203.0.113.10/onvif/device_service"]

        with self.assertRaises(onvif_client.OnvifInspectionError) as raised:
            onvif_client.inspect_onvif_candidate(unsafe)

        self.assertEqual(raised.exception.code, "unsafe_endpoint")

    def test_non_onvif_candidate_is_rejected_without_network_request(self) -> None:
        with patch.object(onvif_client.urllib.request, "urlopen") as request:
            with self.assertRaises(onvif_client.OnvifInspectionError) as raised:
                onvif_client.inspect_onvif_candidate({"ip": "192.168.10.20", "onvif": None})

        self.assertEqual(raised.exception.code, "not_onvif")
        request.assert_not_called()


PTZ_SERVICES = b"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
 xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
 <s:Body><tds:GetServicesResponse><tds:Service>
  <tds:Namespace>http://www.onvif.org/ver20/ptz/wsdl</tds:Namespace>
  <tds:XAddr>http://192.168.10.20:2020/onvif/ptz_service</tds:XAddr>
 </tds:Service></tds:GetServicesResponse></s:Body>
</s:Envelope>"""

PTZ_CONFIGURATIONS = b"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
 xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema">
 <s:Body><tptz:GetConfigurationsResponse>
  <tptz:PTZConfiguration token="ptz0"><tt:Name>ptz0</tt:Name><tt:NodeToken>node0</tt:NodeToken></tptz:PTZConfiguration>
 </tptz:GetConfigurationsResponse></s:Body>
</s:Envelope>"""

PTZ_PRESETS = b"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
 xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema">
 <s:Body><tptz:GetPresetsResponse>
  <tptz:Preset token="1"><tt:Name>Entrance</tt:Name></tptz:Preset>
 </tptz:GetPresetsResponse></s:Body>
</s:Envelope>"""

PTZ_EMPTY_OK = b"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
 <s:Body><tptz:ContinuousMoveResponse xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl"/></s:Body>
</s:Envelope>"""

PTZ_SERVICES_TWO_CANDIDATES = b"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
 xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
 <s:Body><tds:GetServicesResponse><tds:Service>
  <tds:Namespace>http://www.onvif.org/ver20/ptz/wsdl</tds:Namespace>
  <tds:XAddr>http://192.168.10.20:2020/onvif/ptz_service</tds:XAddr>
 </tds:Service></tds:GetServicesResponse></s:Body>
</s:Envelope>"""

PROFILES_WITH_PTZ_LINK = b"""<?xml version="1.0"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
 xmlns:trt="http://www.onvif.org/ver10/media/wsdl"
 xmlns:tt="http://www.onvif.org/ver10/schema">
 <env:Body><trt:GetProfilesResponse>
  <trt:Profiles token="profile_main"><tt:Name>Main stream</tt:Name>
   <tt:VideoSourceConfiguration><tt:SourceToken>sensor</tt:SourceToken></tt:VideoSourceConfiguration>
   <tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding></tt:VideoEncoderConfiguration>
  </trt:Profiles>
  <trt:Profiles token="profile_ptz"><tt:Name>PTZ stream</tt:Name>
   <tt:VideoSourceConfiguration><tt:SourceToken>sensor</tt:SourceToken></tt:VideoSourceConfiguration>
   <tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding></tt:VideoEncoderConfiguration>
   <tt:PTZConfiguration token="ptz0"><tt:Name>ptz0</tt:Name></tt:PTZConfiguration>
  </trt:Profiles>
 </trt:GetProfilesResponse></env:Body>
</env:Envelope>"""

PROFILES_TWO_PTZ_LINKS = b"""<?xml version="1.0"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
 xmlns:trt="http://www.onvif.org/ver10/media/wsdl"
 xmlns:tt="http://www.onvif.org/ver10/schema">
 <env:Body><trt:GetProfilesResponse>
  <trt:Profiles token="profile_a"><tt:Name>Channel A</tt:Name>
   <tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding></tt:VideoEncoderConfiguration>
   <tt:PTZConfiguration token="ptzA"><tt:Name>ptzA</tt:Name></tt:PTZConfiguration>
  </trt:Profiles>
  <trt:Profiles token="profile_b"><tt:Name>Channel B</tt:Name>
   <tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding></tt:VideoEncoderConfiguration>
   <tt:PTZConfiguration token="ptzB"><tt:Name>ptzB</tt:Name></tt:PTZConfiguration>
  </trt:Profiles>
 </trt:GetProfilesResponse></env:Body>
</env:Envelope>"""


def _stream_uri_response(uri: str) -> bytes:
    return (
        '<?xml version="1.0"?>'
        '<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"'
        ' xmlns:trt="http://www.onvif.org/ver10/media/wsdl">'
        f"<env:Body><trt:GetStreamUriResponse><trt:MediaUri><trt:Uri>{uri}</trt:Uri>"
        "</trt:MediaUri></trt:GetStreamUriResponse></env:Body></env:Envelope>"
    ).encode("utf-8")


class OnvifPtzClientTests(unittest.TestCase):
    def test_discover_ptz_service_finds_and_sanitizes_xaddr(self) -> None:
        with patch.object(
            onvif_client.urllib.request, "urlopen",
            side_effect=[FakeResponse(PTZ_SERVICES), FakeResponse(PTZ_CONFIGURATIONS)],
        ):
            ptz_url = onvif_client.discover_ptz_service(
                "http://192.168.10.20:2020/onvif/device_service", "192.168.10.20"
            )

        self.assertEqual(ptz_url, "http://192.168.10.20:2020/onvif/ptz_service")

    def test_discover_ptz_service_falls_back_to_guessed_path_without_declared_service(self) -> None:
        with patch.object(
            onvif_client.urllib.request, "urlopen",
            side_effect=[FakeResponse(SERVICES), FakeResponse(PTZ_CONFIGURATIONS)],
        ):
            ptz_url = onvif_client.discover_ptz_service(
                "http://192.168.10.20:2020/onvif/device_service", "192.168.10.20"
            )

        self.assertEqual(ptz_url, "http://192.168.10.20:2020/onvif/ptz_service")

    def test_discover_ptz_service_rejects_a_response_that_is_not_a_configurations_response(self) -> None:
        # A candidate URL that happens to answer with some other valid,
        # fault-free SOAP response (e.g. a reused device-service endpoint)
        # must not be mistaken for the real PTZ service.
        def respond(request, timeout):
            body = request.data.decode("utf-8")
            return FakeResponse(PTZ_SERVICES if "GetServices" in body else SERVICES)

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=respond):
            with self.assertRaises(onvif_client.OnvifInspectionError) as raised:
                onvif_client.discover_ptz_service(
                    "http://192.168.10.20:2020/onvif/device_service", "192.168.10.20"
                )

        self.assertEqual(raised.exception.code, "ptz_unavailable")

    def test_discover_ptz_service_returns_none_when_get_services_itself_fails(self) -> None:
        with patch.object(
            onvif_client.urllib.request, "urlopen", side_effect=urllib.error.URLError("unreachable")
        ):
            with self.assertRaises(onvif_client.OnvifInspectionError):
                onvif_client.discover_ptz_service(
                    "http://192.168.10.20:2020/onvif/device_service", "192.168.10.20"
                )

    def test_get_ptz_configurations_parses_token_and_node(self) -> None:
        with patch.object(onvif_client.urllib.request, "urlopen", return_value=FakeResponse(PTZ_CONFIGURATIONS)):
            configs = onvif_client.get_ptz_configurations("http://192.168.10.20:2020/onvif/ptz_service")

        self.assertEqual(configs, [{"token": "ptz0", "name": "ptz0", "node_token": "node0"}])

    def test_get_presets_parses_token_and_name(self) -> None:
        with patch.object(onvif_client.urllib.request, "urlopen", return_value=FakeResponse(PTZ_PRESETS)):
            presets = onvif_client.get_presets("http://192.168.10.20:2020/onvif/ptz_service", "profile_main")

        self.assertEqual(presets, [{"token": "1", "name": "Entrance"}])

    def test_continuous_move_clamps_velocity_and_posts_profile_token(self) -> None:
        requests = []

        def respond(request, timeout):
            requests.append(request)
            return FakeResponse(PTZ_EMPTY_OK)

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=respond):
            onvif_client.continuous_move(
                "http://192.168.10.20:2020/onvif/ptz_service", "profile_main", pan=5.0, tilt=-5.0, zoom=0.5
            )

        self.assertEqual(len(requests), 1)
        body = requests[0].data.decode("utf-8")
        self.assertIn("ContinuousMove", body)
        self.assertIn("profile_main", body)
        self.assertIn('x="1.0" y="-1.0"', body)
        self.assertIn('x="0.5"', body)

    def test_stop_posts_profile_token(self) -> None:
        requests = []

        def respond(request, timeout):
            requests.append(request)
            return FakeResponse(PTZ_EMPTY_OK)

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=respond):
            onvif_client.stop("http://192.168.10.20:2020/onvif/ptz_service", "profile_main")

        self.assertIn(b"profile_main", requests[0].data)
        self.assertIn(b"<tptz:Stop>", requests[0].data)

    def test_discover_ptz_service_skips_a_candidate_that_does_not_respond_correctly(self) -> None:
        # The declared XAddr 404s (a camera advertising a path that doesn't
        # actually work); discovery must fall through to the next candidate
        # (a guessed path) instead of trusting the declared one blindly.
        calls = []

        def respond(request, timeout):
            calls.append(request.full_url)
            body = request.data.decode("utf-8")
            if "GetServices" in body:
                return FakeResponse(PTZ_SERVICES_TWO_CANDIDATES)
            if request.full_url == "http://192.168.10.20:2020/onvif/ptz_service":
                raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, io.BytesIO(b""))
            return FakeResponse(PTZ_CONFIGURATIONS)

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=respond):
            ptz_url = onvif_client.discover_ptz_service(
                "http://192.168.10.20:2020/onvif/device_service", "192.168.10.20"
            )

        self.assertEqual(ptz_url, "http://192.168.10.20:2020/onvif/PTZ")
        self.assertIn("http://192.168.10.20:2020/onvif/ptz_service", calls)

    def test_ptz_discovery_skips_non_ptz_success_responses(self) -> None:
        for invalid in (
            SERVICES, PTZ_EMPTY_OK,
            PTZ_CONFIGURATIONS.replace(b"ver20/ptz/wsdl", b"ver10/media/wsdl"),
            PTZ_CONFIGURATIONS.replace(b"s:Body", b"s:Header"),
        ):
            with self.subTest(invalid=invalid), patch.object(
                onvif_client.urllib.request, "urlopen",
                side_effect=[FakeResponse(PTZ_SERVICES), FakeResponse(invalid), FakeResponse(PTZ_CONFIGURATIONS)],
            ):
                self.assertEqual(
                    onvif_client.discover_ptz_service("http://192.168.10.20:2020/onvif/device_service", "192.168.10.20"),
                    "http://192.168.10.20:2020/onvif/PTZ",
                )

    def test_ptz_discovery_rejects_only_unrelated_xml(self) -> None:
        with patch.object(onvif_client.urllib.request, "urlopen", return_value=FakeResponse(SERVICES)):
            with self.assertRaises(onvif_client.OnvifInspectionError) as error:
                onvif_client.discover_ptz_service("http://192.168.10.20/onvif/device_service", "192.168.10.20")
            self.assertEqual(error.exception.code, "ptz_unavailable")

    def test_discover_ptz_service_raises_when_every_candidate_fails(self) -> None:
        def respond(request, timeout):
            body = request.data.decode("utf-8")
            if "GetServices" in body:
                return FakeResponse(PTZ_SERVICES)
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, io.BytesIO(b""))

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=respond):
            with self.assertRaises(onvif_client.OnvifInspectionError) as raised:
                onvif_client.discover_ptz_service(
                    "http://192.168.10.20:2020/onvif/device_service", "192.168.10.20"
                )

        self.assertEqual(raised.exception.code, "onvif_error")

    def test_select_ptz_profile_keeps_preferred_token_when_it_is_ptz_capable(self) -> None:
        def respond(request, timeout):
            body = request.data.decode("utf-8")
            if "GetServices" in body:
                return FakeResponse(SERVICES)
            return FakeResponse(PROFILES_WITH_PTZ_LINK)

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=respond):
            profile_token = onvif_client.select_ptz_profile(
                "http://192.168.10.20:2020/onvif/device_service", "192.168.10.20", "profile_ptz"
            )

        self.assertEqual(profile_token, "profile_ptz")

    def test_select_ptz_profile_switches_away_from_a_profile_with_no_ptz_link(self) -> None:
        def respond(request, timeout):
            body = request.data.decode("utf-8")
            if "GetServices" in body:
                return FakeResponse(SERVICES)
            return FakeResponse(PROFILES_WITH_PTZ_LINK)

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=respond):
            profile_token = onvif_client.select_ptz_profile(
                "http://192.168.10.20:2020/onvif/device_service", "192.168.10.20", "profile_main"
            )

        self.assertEqual(profile_token, "profile_ptz")

    def test_ptz_profile_never_switches_to_another_video_source(self):
        profiles = PROFILES_WITH_PTZ_LINK.replace(b">sensor<", b">other<", 1)
        # Audio may be shared across independent camera channels.
        profiles = profiles.replace(
            b"<tt:VideoSourceConfiguration>",
            b"<tt:AudioSourceConfiguration><tt:SourceToken>mic</tt:SourceToken></tt:AudioSourceConfiguration>"
            b"<tt:VideoSourceConfiguration>",
        )
        with patch.object(onvif_client.urllib.request, "urlopen",
                          side_effect=[FakeResponse(SERVICES), FakeResponse(profiles)]):
            with self.assertRaises(onvif_client.OnvifInspectionError):
                onvif_client.select_ptz_profile("http://192.168.10.20/onvif/device_service",
                                                "192.168.10.20", "profile_main")

    def test_select_ptz_profile_falls_back_to_preferred_when_no_link_is_reported(self) -> None:
        # Some cameras (e.g. cheap XMeye/Xiongmai stacks) support PTZ without
        # reporting a PTZConfiguration link on any profile; previously-working
        # cameras like that must keep using their stored profile token.
        def respond(request, timeout):
            body = request.data.decode("utf-8")
            if "GetServices" in body:
                return FakeResponse(SERVICES)
            return FakeResponse(PROFILES)

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=respond):
            profile_token = onvif_client.select_ptz_profile(
                "http://192.168.10.20:2020/onvif/device_service", "192.168.10.20", "profile_sub"
            )

        self.assertEqual(profile_token, "profile_sub")

    def test_select_ptz_profile_disambiguates_by_stream_uri_when_multiple_links_exist(self) -> None:
        # Two imported channels on the same physical device: neither's
        # synthetic "import-..." token matches a real ONVIF profile, so this
        # must match by the adopted stream's own URI instead of guessing.
        def respond(request, timeout):
            body = request.data.decode("utf-8")
            if "GetServices" in body:
                return FakeResponse(SERVICES)
            if "GetProfiles" in body:
                return FakeResponse(PROFILES_TWO_PTZ_LINKS)
            if "profile_a" in body:
                return FakeResponse(_stream_uri_response("rtsp://192.168.10.20:554/ch1"))
            return FakeResponse(_stream_uri_response("rtsp://192.168.10.20:554/ch2"))

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=respond):
            profile_token = onvif_client.select_ptz_profile(
                "http://192.168.10.20:2020/onvif/device_service",
                "192.168.10.20",
                None,
                stream_uri="rtsp://192.168.10.20:554/ch2",
            )

        self.assertEqual(profile_token, "profile_b")

    def test_select_ptz_profile_raises_when_ambiguous_and_unmatched(self) -> None:
        # Same shared-device scenario, but the stored URI doesn't match any
        # of the device's PTZ-capable profiles — refuse rather than guess,
        # since sending Move/Stop to the wrong channel's actuator is worse
        # than refusing to move it.
        def respond(request, timeout):
            body = request.data.decode("utf-8")
            if "GetServices" in body:
                return FakeResponse(SERVICES)
            if "GetProfiles" in body:
                return FakeResponse(PROFILES_TWO_PTZ_LINKS)
            return FakeResponse(_stream_uri_response("rtsp://192.168.10.20:554/unrelated"))

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=respond):
            with self.assertRaises(onvif_client.OnvifInspectionError) as raised:
                onvif_client.select_ptz_profile(
                    "http://192.168.10.20:2020/onvif/device_service",
                    "192.168.10.20",
                    None,
                    stream_uri="rtsp://192.168.10.20:554/ch2",
                )

        self.assertEqual(raised.exception.code, "ptz_unavailable")

    def test_continuous_move_without_timeout_omits_timeout_element(self) -> None:
        requests = []

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=lambda r, timeout: requests.append(r) or FakeResponse(PTZ_EMPTY_OK)):
            onvif_client.continuous_move("http://192.168.10.20:2020/onvif/ptz_service", "profile_main", pan=1.0, tilt=0.0)

        self.assertNotIn(b"Timeout", requests[0].data)

    def test_continuous_move_with_timeout_sends_camera_side_timeout(self) -> None:
        requests = []

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=lambda r, timeout: requests.append(r) or FakeResponse(PTZ_EMPTY_OK)):
            onvif_client.continuous_move(
                "http://192.168.10.20:2020/onvif/ptz_service",
                "profile_main",
                pan=1.0,
                tilt=0.0,
                move_timeout_seconds=2.0,
            )

        body = requests[0].data.decode("utf-8")
        self.assertIn("<tptz:Timeout>PT2S</tptz:Timeout>", body)

    def test_goto_preset_posts_profile_and_preset_tokens(self) -> None:
        requests = []

        def respond(request, timeout):
            requests.append(request)
            return FakeResponse(PTZ_EMPTY_OK)

        with patch.object(onvif_client.urllib.request, "urlopen", side_effect=respond):
            onvif_client.goto_preset("http://192.168.10.20:2020/onvif/ptz_service", "profile_main", "1")

        body = requests[0].data.decode("utf-8")
        self.assertIn("profile_main", body)
        self.assertIn("<tptz:PresetToken>1</tptz:PresetToken>", body)

    def test_ptz_node_limits_and_zoom_spaces(self):
        for space, zoom in [("AbsoluteZoomPositionSpace", False), ("ContinuousZoomVelocitySpace", True)]:
            root = onvif_client.ET.fromstring(
                f"<PTZNode><SupportedPTZSpaces><{space}/></SupportedPTZSpaces>"
                "<MaximumNumberOfPresets>8</MaximumNumberOfPresets></PTZNode>"
            )
            with patch.object(onvif_client, "_soap_post", return_value=root) as post:
                caps = onvif_client.ptz_capabilities("camera")
            self.assertEqual(caps, {"max_presets": 8, "continuous_zoom": zoom})
            self.assertEqual(post.call_args.args[1], onvif_client.PTZ_NAMESPACE + "/GetNodes")

    def test_ptz_ambiguous_nodes_do_not_inherit_the_first_limit(self):
        root = onvif_client.ET.fromstring(
            "<Nodes><PTZNode><MaximumNumberOfPresets>0</MaximumNumberOfPresets></PTZNode><PTZNode/></Nodes>"
        )
        with patch.object(onvif_client, "_soap_post", return_value=root):
            self.assertEqual(onvif_client.ptz_capabilities("camera"), {})

    def test_ptz_preset_list_keeps_slots_above_32(self):
        root = onvif_client.ET.fromstring(
            "<Presets>" + "".join(f'<Preset token="{i}"/>' for i in range(64)) + "</Presets>"
        )
        self.assertEqual(len(onvif_client._presets(root)), 64)

    def test_ptz_create_escapes_text_and_never_targets_an_existing_slot(self):
        reply = onvif_client.ET.fromstring("<SetPresetResponse><PresetToken>new</PresetToken></SetPresetResponse>")
        with patch.object(onvif_client, "_soap_post", return_value=reply) as post:
            token = onvif_client.create_preset("camera", "a&b", "A < B")
        self.assertEqual(token, "new")
        self.assertEqual(post.call_args.args[1], onvif_client.PTZ_NAMESPACE + "/SetPreset")
        body = post.call_args.args[2]
        self.assertIn("<tptz:ProfileToken>a&amp;b</tptz:ProfileToken>", body)
        self.assertIn("<tptz:PresetName>A &lt; B</tptz:PresetName>", body)
        self.assertNotIn("PresetToken", body)

    def test_ptz_create_does_not_retry_an_unconfirmed_save(self):
        reply = onvif_client.ET.fromstring("<SetPresetResponse/>")
        with patch.object(onvif_client, "_soap_post", return_value=reply) as post:
            with self.assertRaises(onvif_client.OnvifInspectionError):
                onvif_client.create_preset("camera", "main", "Window")
        post.assert_called_once()


if __name__ == "__main__":
    unittest.main()
