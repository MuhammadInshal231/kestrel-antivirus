import json
import os
import socket
from typing import Any, Callable, Dict, Generator, Optional


class IpcError(Exception):
    pass


class EngineOfflineError(IpcError):
    pass


class PermissionDeniedError(IpcError):
    pass


def elide_text(value: Any, max_len: int = 120) -> str:
    """Sanitize untrusted engine strings for plain-text display and elide long values."""
    s = "" if value is None else str(value)
    # Strip ASCII control characters except space
    s = "".join(ch if (ord(ch) >= 32 or ch == " ") else " " for ch in s)
    if len(s) > max_len:
        return s[: max_len - 3] + "..."
    return s


def resolve_socket_path() -> str:
    env_sock = os.environ.get("KESTREL_SOCK")
    if env_sock:
        return env_sock
    if os.path.exists("/run/kestrel/engine.sock"):
        return "/run/kestrel/engine.sock"
    if os.path.exists("/tmp/kestrel_engine.sock"):
        return "/tmp/kestrel_engine.sock"
    return "/run/kestrel/engine.sock"


class KestrelIpcClient:
    """Thread-safe unprivileged JSON-RPC 2.0 + NDJSON client over Unix domain socket."""

    def __init__(self, sock_path: Optional[str] = None, timeout: float = 3.0):
        self._explicit_sock_path = sock_path
        self.sock_path = sock_path or resolve_socket_path()
        self.timeout = timeout
        self._req_id = 1

    def _connect(self) -> socket.socket:
        sock_path = self._explicit_sock_path or resolve_socket_path()
        self.sock_path = sock_path
        if not os.path.exists(sock_path):
            raise EngineOfflineError(f"Engine not running (socket not found: {sock_path})")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(sock_path)
            return s
        except PermissionError as exc:
            s.close()
            raise PermissionDeniedError(f"Permission denied connecting to {sock_path}") from exc
        except OSError as exc:
            s.close()
            raise EngineOfflineError(f"Engine offline ({exc})") from exc

    def call(self, method: str, params: Optional[Dict[str, Any]] = None) -> Any:
        s = self._connect()
        try:
            req_id = self._req_id
            self._req_id += 1
            payload: Dict[str, Any] = {"jsonrpc": "2.0", "method": method, "id": req_id}
            if params:
                payload.update(params)
            s.sendall((json.dumps(payload) + "\n").encode("utf-8"))

            chunks = []
            while True:
                data = s.recv(65536)
                if not data:
                    break
                chunks.append(data)
                if b"\n" in data:
                    break
            raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
            if not raw:
                raise EngineOfflineError("Empty response from engine")
            # If multiple NDJSON lines arrived, take the final JSON-RPC response
            last_line = raw.splitlines()[-1]
            resp = json.loads(last_line)
            if "error" in resp:
                err = resp["error"]
                raise IpcError(err.get("message", "Unknown engine error"))
            return resp.get("result")
        finally:
            s.close()

    def scan_stream(
        self,
        target: str,
        on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
        cancel_flag: Optional[Callable[[], bool]] = None,
    ) -> Any:
        s = self._connect()
        s.settimeout(1.0)
        try:
            req_id = self._req_id
            self._req_id += 1
            payload = {"jsonrpc": "2.0", "method": "scan", "target": target, "id": req_id}
            s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            buf = ""
            streamed_items = []
            last_scanned = 0
            while True:
                if cancel_flag and cancel_flag():
                    return {
                        "cancelled": True,
                        "finalized_early": True,
                        "total_scanned": last_scanned,
                        "results": streamed_items,
                    }
                try:
                    chunk = s.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                buf += chunk.decode("utf-8", errors="replace")
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    msg = json.loads(line)
                    if msg.get("stream") == "progress":
                        last_scanned = int(msg.get("scanned", last_scanned + 1))
                        streamed_items.append({
                            "path": msg.get("path") or msg.get("file", ""),
                            "verdict": msg.get("verdict", "Safe"),
                            "provenance": msg.get("provenance", "USER_FILE"),
                            "package": msg.get("package", ""),
                            "score": msg.get("score", 0),
                            "threat": msg.get("threat", "Clean"),
                            "details": msg.get("details", ""),
                        })
                        if on_progress:
                            on_progress(msg)
                    elif "error" in msg:
                        raise IpcError(msg["error"].get("message", "Scan failed"))
                    elif "result" in msg:
                        res = msg["result"]
                        if isinstance(res, str):
                            return {"summary": res, "results": streamed_items}
                        return res
            raise EngineOfflineError("Engine disconnected before completing scan")
        finally:
            s.close()

    def subscribe_behavior(self) -> Generator[Dict[str, Any], None, None]:
        s = self._connect()
        s.settimeout(1.0)
        try:
            req_id = self._req_id
            self._req_id += 1
            payload = {"jsonrpc": "2.0", "method": "behavior_subscribe", "id": req_id}
            s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            buf = ""
            while True:
                try:
                    chunk = s.recv(65536)
                except socket.timeout:
                    yield {"_heartbeat": True}
                    continue
                if not chunk:
                    break
                buf += chunk.decode("utf-8", errors="replace")
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    yield json.loads(line)
        finally:
            s.close()
