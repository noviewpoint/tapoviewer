"""tapo_cloud_view.py - minimal Tapo cloud-relay live viewer (video only).

Works like the official app / Topo: logs in to the TP-Link cloud, asks for a
stream relay for one camera, reads the MPEG-TS video from the relay and pipes
it into ffplay. No LAN access to the camera needed.

Needs: Python 3.9+, ffplay on PATH (or --ffplay PATH), and tapo-cloud-roots.pem
next to this file. No pip packages.

    python tapo_cloud_view.py --list
    python tapo_cloud_view.py --camera 0
    python tapo_cloud_view.py --camera 0 --sd --record clip.ts

Protocol details are based on the MIT-licensed Topo project
(github.com/filirnd/topo). Unofficial: uses undocumented endpoints and the
Android app's client identifiers. Use a dedicated Tapo account (camera shared
to it) rather than your main one.
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

APP_NAME = "TP-Link_Tapo_Android"
APP_VERSION = "3.21.114"
LOGIN_URL = "https://n-wap-gw.tplinkcloud.com"
CIPC_URL = "https://cipc.api.cloud"
# Client identifiers of the Tapo Android app (not your account credentials).
ACCESS_KEY = "4d11b6b9d5ea4d19a829adbb9714b057"
ACCESS_SECRET = "6ed7d97f3e73467f8a5bab90b577ba4c"
BOUNDARY = b"--device-stream-boundary--"
CA_FILE = Path(__file__).resolve().parent / "tapo-cloud-roots.pem"


def state_dir():
    if os.name == "nt":
        root = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        root = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    return root / "tapo-cloud-view"


def terminal_uuid():
    """Stable per-install ID so the cloud can remember you passed MFA once."""
    path = state_dir() / "terminal_uuid"
    try:
        value = path.read_text().strip()
        if value:
            return value
    except OSError:
        pass
    value = uuid.uuid4().hex.upper()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value + "\n")
    except OSError:
        pass
    return value


def tls_context():
    ctx = ssl.create_default_context()  # system roots + hostname checking
    ctx.load_verify_locations(cafile=str(CA_FILE))  # + TP-Link roots (this app only)
    return ctx


def code_of(d):
    for key in ("error_code", "errorCode"):
        if isinstance(d, dict) and key in d:
            try:
                return int(d[key])
            except (TypeError, ValueError):
                return 1
    return 0


def result_of(resp):
    r = resp.get("result")
    return r if isinstance(r, dict) else {}


def sign_headers(body, endpoint, nonce=None):
    """Request signature the Android app attaches to account-API calls."""
    md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
    ts = "9999999999"
    nonce = nonce or str(uuid.uuid4())
    msg = "\n".join((md5, ts, nonce, endpoint))
    sig = hmac.new(ACCESS_SECRET.encode(), msg.encode(), hashlib.sha1).hexdigest()
    return {
        "Content-Type": "application/json; charset=UTF-8",
        "Content-MD5": md5,
        "X-Authorization": (f"Timestamp={ts}, Nonce={nonce}, "
                            f"AccessKey={ACCESS_KEY}, Signature={sig}"),
        "User-Agent": "okhttp/3.12.13",
    }


class Cloud:
    def __init__(self):
        self.ctx = tls_context()
        self.token = ""
        self.tuuid = terminal_uuid()
        self.cipc_url = CIPC_URL

    # -- low level -------------------------------------------------------
    def _post(self, url, body, headers):
        req = Request(url, data=body, headers=headers, method="POST")
        try:
            with urlopen(req, context=self.ctx, timeout=30) as r:
                raw = r.read()
        except HTTPError as exc:
            raw = exc.read()
        except URLError as exc:
            raise RuntimeError(f"network error: {exc.reason}") from exc
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("non-JSON response from cloud") from exc
        if not isinstance(data, dict):
            raise RuntimeError("unexpected cloud response")
        return data

    @staticmethod
    def _body(payload):
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()

    def api(self, base, endpoint, payload, auth=False):
        body = self._body(payload)
        url = base.rstrip("/") + endpoint
        if auth:
            url += "?" + urlencode({"token": self.token})
        return self._post(url, body, sign_headers(body, endpoint))

    def cipc(self, endpoint, payload, player_id):
        body = self._body(payload)
        headers = {
            "Authorization": self.token,  # raw token, no prefix, for this service
            "Content-Type": "application/json; charset=UTF-8",
            "User-Agent": f"Tapo_APP/Linux/{APP_VERSION}_Android/Android {platform.release()}",
            "X-Client-Id": player_id,
            "X-Source": "tapo-app",
            "X-Brand": "TPLINK",
            "X-Ca-Type": "cloud-self",
            "X-Request-Signature": uuid.uuid4().hex[:10],
        }
        return self._post(self.cipc_url.rstrip("/") + endpoint, body, headers)

    # -- account ---------------------------------------------------------
    def _login_payload(self, email, password):
        return {
            "appType": APP_NAME,
            "appVersion": APP_VERSION,
            "cloudPassword": password,
            "cloudUserName": email,
            "platform": f"Android {platform.release()}",
            "refreshTokenNeeded": False,
            "supportBindAccount": False,
            "terminalMeta": "1",
            "terminalName": "tapo-cloud-view",
            "terminalUUID": self.tuuid,
        }

    def login(self, email, password):
        payload = self._login_payload(email, password)
        base = LOGIN_URL
        resp = self.api(base, "/api/v2/account/login", payload)
        if code_of(resp) != 0:
            raise RuntimeError(f"login rejected: code {code_of(resp)}")
        result = result_of(resp)
        # Accounts in other regions are redirected to a regional server.
        if code_of(result) == -20212 and result.get("appServerUrl"):
            base = str(result["appServerUrl"])
            host = urlsplit(base).hostname or ""
            if urlsplit(base).scheme != "https":
                raise RuntimeError("regional server is not HTTPS; refusing to send password")
            if not host.endswith("tplinkcloud.com"):
                if input(f"Cloud asks to log in at {host}. Send password there? [y/N] ").lower() != "y":
                    raise RuntimeError("aborted")
            resp = self.api(base, "/api/v2/account/login", payload)
            if code_of(resp) != 0:
                raise RuntimeError(f"regional login rejected: code {code_of(resp)}")
            result = result_of(resp)
        if result.get("MFAProcessId"):
            result = self._mfa(base, email, password, result)
        if not result.get("token"):
            raise RuntimeError("login response has no token")
        self.token = str(result["token"])
        return base

    def _mfa(self, base, email, password, result):
        supported = result.get("supportedMFATypes") or [2]
        choice = int(input(f"MFA method {supported} (2=email code, 1=Tapo app push) [2]: ").strip() or "2")
        endpoint = ("/api/v2/account/getPushVC4TerminalMFA" if choice == 1
                    else "/api/v2/account/getEmailVC4TerminalMFA")
        sent = self.api(base, endpoint, {"appType": APP_NAME, "cloudPassword": password,
                                         "cloudUserName": email, "terminalUUID": self.tuuid})
        if code_of(sent) != 0 or code_of(result_of(sent)) != 0:
            raise RuntimeError("could not request MFA code")
        code = input("MFA code: ").strip()
        checked = self.api(base, "/api/v2/account/checkMFACodeAndLogin", {
            "appType": APP_NAME, "cloudUserName": email, "code": code,
            "MFAProcessId": str(result["MFAProcessId"]), "MFAType": choice,
            "terminalBindEnabled": True})
        if code_of(checked) != 0 or code_of(result_of(checked)) != 0:
            raise RuntimeError("MFA code rejected")
        return result_of(checked)

    def cameras(self, base):
        resp = self.api(base, "/api/v2/common/getDeviceListByPage",
                        {"deviceTypeList": ["SMART.IPCAMERA"], "index": 0, "limit": 20}, auth=True)
        if code_of(resp) != 0:
            raise RuntimeError(f"device list rejected: code {code_of(resp)}")
        devices = result_of(resp).get("deviceList", [])
        return devices if isinstance(devices, list) else []

    def discover_cipc(self, base):
        resp = self.api(base, "/api/v2/common/getAppServiceUrl",
                        {"serviceIds": ["cipc.api.cloud"]}, auth=True)
        if code_of(resp) != 0:
            raise RuntimeError(f"relay discovery rejected: code {code_of(resp)}")
        url = (result_of(resp).get("serviceUrls") or {}).get("cipc.api.cloud")
        if not url:
            raise RuntimeError("relay service URL missing")
        self.cipc_url = str(url).replace("http://", "https://", 1)


# -- relay stream ---------------------------------------------------------
class Reader:
    """Buffered reader over the relay socket."""

    def __init__(self, sock):
        self.sock, self.buf = sock, bytearray()

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise EOFError("relay closed the connection")
        self.buf.extend(chunk)

    def until(self, sep):
        while sep not in self.buf:
            if len(self.buf) > 65536:
                raise RuntimeError("relay header too large")
            self._fill()
        i = self.buf.find(sep)
        data = bytes(self.buf[:i])
        del self.buf[:i + len(sep)]
        return data

    def copy(self, length, sink):
        """Stream exactly `length` bytes into sink as they arrive (low latency)."""
        while length > 0:
            if not self.buf:
                self._fill()
            take = bytes(self.buf[:length])
            del self.buf[:len(take)]
            sink.write(take)
            length -= len(take)


def connect_tls(host, port, ctx):
    plain = socket.create_connection((host, port), timeout=15)
    tls = ctx.wrap_socket(plain, server_hostname=host)
    tls.settimeout(20)
    return tls


def request_relay(cloud, base, device, hd=True):
    """Ask the cloud for a relay, then open it. Returns a Reader on the stream."""
    cloud.discover_cipc(base)
    player_id = str(uuid.uuid4())
    resp = cloud.cipc("/v2/relay/request", {
        "deviceId": str(device.get("deviceId") or ""),
        "dataTimeoutCount": 0,
        "cloudType": 2,
        "deviceType": device.get("deviceType") or "SMART.IPCAMERA",
        "playerId": player_id,
        "rootCaVer": "1",
        "streamType": 0,
        "preConnection": 0,
        "resolution": "HD" if hd else "SD",
    }, player_id)
    info = result_of(resp)
    if code_of(resp) != 0:
        raise RuntimeError(f"relay rejected: code {code_of(resp)}")
    url = str(info.get("relayUrl") or "")
    token = str(info.get("relayToken") or info.get("sessionToken") or "")
    if not url or not token:
        raise RuntimeError("incomplete relay response")
    parsed = urlsplit(url if "://" in url else "https://" + url)
    if not parsed.hostname:
        raise RuntimeError("relay has no hostname")
    path = (parsed.path or "/") + ("?" + parsed.query + "&" if parsed.query else "?") + "retryTime=0"
    headers = {
        "Host": parsed.hostname,
        "User-Agent": f"Client=TP-Link_Tapo_Android Android {APP_VERSION}/1.3",
        "Keep-Relay": "3600",
        "Accept": "*/*",
        "Content-Type": "multipart/mixed;boundary=--client-stream-boundary--",
        "Content-Length": "9223372036854775807",
        "X-token": token,
        "X-Client-Model": str(device.get("deviceModel") or "C200"),
        "X-Client-UUID": player_id,
        "X-Redirect-Times": "0",
        "X-Pull-Mode": "2",
        "X-Version": "2.0",
        "X-Arrive-Latency": "0",
        "Connection": "Keep-alive",
    }
    if info.get("elbCookie"):
        headers["Cookie"] = str(info["elbCookie"])
    raw = (f"POST {path} HTTP/1.1\r\n"
           + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n").encode("ascii")
    sock = connect_tls(parsed.hostname, parsed.port or 443, cloud.ctx)
    sock.sendall(raw)
    return Reader(sock)


def pump(reader, sink):
    """Read the multipart relay response and write the MPEG-TS payloads to sink."""
    head = reader.until(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.1 200"):
        raise RuntimeError("relay refused the stream: " + head.split(b"\r\n")[0].decode("latin1"))
    while True:
        line = reader.until(b"\r\n")
        if BOUNDARY not in line:  # blank lines / stray bytes between parts
            continue
        part = {}
        while True:
            h = reader.until(b"\r\n")
            if not h:
                break
            k, _, v = h.decode("latin1").partition(":")
            part[k.strip().lower()] = v.strip()
        if part.get("x-if-encrypt") == "1":
            raise RuntimeError("relay video is encrypted (not supported)")
        length = int(part.get("content-length", "0") or 0)
        if length > 0:
            reader.copy(length, sink)


class Sink:
    """Writes video to ffplay's stdin and optionally to a .ts file."""

    def __init__(self, player_stdin, record_path=None):
        self.player = player_stdin
        self.record = open(record_path, "ab") if record_path else None

    def write(self, data):
        self.player.write(data)
        self.player.flush()
        if self.record:
            self.record.write(data)

    def close(self):
        if self.record:
            self.record.close()


def start_ffplay(path, title):
    return subprocess.Popen(
        [path, "-window_title", title, "-hide_banner", "-loglevel", "warning",
         "-fflags", "nobuffer", "-flags", "low_delay", "-framedrop", "-sync", "video",
         "-probesize", "32768", "-analyzeduration", "0", "-f", "mpegts", "-i", "pipe:0"],
        stdin=subprocess.PIPE, bufsize=0)


def main():
    ap = argparse.ArgumentParser(description="Minimal Tapo cloud live viewer")
    ap.add_argument("--list", action="store_true", help="list cameras and exit")
    ap.add_argument("--camera", type=int, help="camera index from --list")
    ap.add_argument("--sd", action="store_true", help="lower resolution stream")
    ap.add_argument("--record", metavar="FILE.ts", help="also save the raw stream")
    ap.add_argument("--ffplay", default=shutil.which("ffplay"), help="path to ffplay")
    args = ap.parse_args()

    email = os.environ.get("TAPO_EMAIL") or input("Tapo account email: ").strip()
    password = os.environ.get("TAPO_PASS") or getpass.getpass("Tapo account password: ")
    cloud = Cloud()
    base = cloud.login(email, password)
    del password  # never stored; token stays in memory only
    devices = cloud.cameras(base)
    if not devices:
        sys.exit("No cameras on this account.")
    for i, d in enumerate(devices):
        print(f"[{i}] {d.get('alias') or d.get('deviceName')}  ({d.get('deviceModel')})")
    if args.list:
        return
    index = args.camera if args.camera is not None else (
        0 if len(devices) == 1 else int(input("Camera index: ")))
    device = devices[index]
    if not args.ffplay:
        sys.exit("ffplay not found. Install FFmpeg or pass --ffplay PATH.")

    player = start_ffplay(args.ffplay, f"Tapo - {device.get('alias') or 'camera'}")
    sink = Sink(player.stdin, args.record)
    try:
        while player.poll() is None:  # reconnect until the window is closed
            try:
                pump(request_relay(cloud, base, device, hd=not args.sd), sink)
            except (OSError, EOFError, RuntimeError, ssl.SSLError) as exc:
                if player.poll() is not None or isinstance(exc, BrokenPipeError):
                    break
                print(f"Stream problem: {exc} - retrying in 2 s")
                time.sleep(2)
    except KeyboardInterrupt:
        pass
    finally:
        sink.close()
        if player.poll() is None:
            player.terminate()


if __name__ == "__main__":
    main()
