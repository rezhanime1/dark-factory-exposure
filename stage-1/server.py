from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import re
import signal
import sys
from typing import Any, Optional
from urllib.parse import parse_qs, unquote, urlsplit

from store import DomainError, ExposureStore
from validation import (
    ID_RE,
    ValidationError,
    canonical_json,
    parse_json_object,
    validate_advisory_body,
    validate_change_body,
    validate_exploited_body,
    validate_export_document,
    validate_plan_body,
    validate_release_body,
    validate_reset_body,
    validate_scan_body,
    validate_token_body,
)

ADVISORY_EXPLOITED_RE = re.compile(r"^/advisories/([^/]+)/exploited\Z")
ADVISORY_RE = re.compile(r"^/advisories/([^/]+)\Z")
DEPLOYMENT_SCANS_RE = re.compile(r"^/deployments/([^/]+)/scans\Z")
DEPLOYMENT_CHANGES_RE = re.compile(r"^/deployments/([^/]+)/changes\Z")
DEPLOYMENT_RE = re.compile(r"^/deployments/([^/]+)\Z")


class ExposureHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256

    def __init__(self, server_address: tuple[str, int], RequestHandlerClass: type, store: ExposureStore):
        self.store = store
        super().__init__(server_address, RequestHandlerClass)


class ExposureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ExposureHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body_str: str) -> None:
        data = body_str.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _send_no_content(self) -> None:
        self.send_response(204)
        self.send_header("Connection", "close")
        self.end_headers()

    def _send_error(self, err: DomainError) -> None:
        self._send_json(err.status, err.to_body())

    def _read_body(self) -> bytes:
        te = self.headers.get("Transfer-Encoding")
        if te and te.lower().strip() == "chunked":
            chunks: list[bytes] = []
            while True:
                line = self.rfile.readline()
                if not line:
                    raise ValidationError("Unexpected EOF in chunked body")
                size_str = line.split(b";", 1)[0].strip()
                try:
                    size = int(size_str, 16)
                except ValueError as exc:
                    raise ValidationError("Invalid chunk size") from exc
                if size == 0:
                    while True:
                        trailer = self.rfile.readline()
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                chunk = self.rfile.read(size)
                if len(chunk) != size:
                    raise ValidationError("Truncated chunked body")
                chunks.append(chunk)
                crlf = self.rfile.read(2)
                if crlf != b"\r\n":
                    raise ValidationError("Invalid chunk terminator")
            return b"".join(chunks)

        cl_vals = self.headers.get_all("Content-Length")
        if not cl_vals:
            return b""
        if len(cl_vals) != 1:
            raise ValidationError("Multiple Content-Length headers")
        try:
            length = int(cl_vals[0].strip())
        except ValueError as exc:
            raise ValidationError("Invalid Content-Length") from exc
        if length < 0:
            raise ValidationError("Negative Content-Length")
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValidationError("Truncated request body")
        return data

    def _authenticate(self) -> str:
        auth_vals = self.headers.get_all("Authorization")
        if not auth_vals or len(auth_vals) != 1:
            raise DomainError(401, "unauthenticated", "Missing Authorization header")
        auth = auth_vals[0]
        if not auth.startswith("Bearer "):
            raise DomainError(401, "unauthenticated", "Invalid Authorization scheme")
        token = auth[7:]
        if not token:
            raise DomainError(401, "unauthenticated", "Empty bearer token")
        return self.server.store.authenticate(token)

    @staticmethod
    def _authorize(caller: str, allowed_roles: set[str]) -> None:
        role = "team" if caller.startswith("team:") else caller
        if role not in allowed_roles:
            raise DomainError(403, "forbidden", f"Role {role} is not allowed to perform this action")

    def _require_idempotency_key(self) -> str:
        vals = self.headers.get_all("Idempotency-Key")
        if not vals or len(vals) != 1:
            raise ValidationError("Missing or duplicate Idempotency-Key header")
        key = vals[0]
        if len(key) < 1 or len(key) > 200:
            raise ValidationError("Idempotency-Key must be 1 to 200 characters")
        return key

    def _read_json_body(self) -> tuple[dict[str, Any], str]:
        raw = self._read_body()
        parsed = parse_json_object(raw)
        return parsed, canonical_json(parsed)

    def do_GET(self) -> None:
        self.close_connection = True
        try:
            self._handle_get()
        except DomainError as err:
            self._send_error(err)
        except ValidationError as verr:
            self._send_error(DomainError(422, "validation_failed", verr.message))
        except Exception as exc:
            self._send_error(DomainError(500, "internal_error", str(exc)))

    def do_POST(self) -> None:
        self.close_connection = True
        try:
            self._handle_post()
        except DomainError as err:
            self._send_error(err)
        except ValidationError as verr:
            self._send_error(DomainError(422, "validation_failed", verr.message))
        except Exception as exc:
            self._send_error(DomainError(500, "internal_error", str(exc)))

    def do_PUT(self) -> None:
        self.close_connection = True
        self._send_error(DomainError(404, "not_found", "Unknown endpoint"))

    def do_DELETE(self) -> None:
        self.close_connection = True
        self._send_error(DomainError(404, "not_found", "Unknown endpoint"))

    def do_PATCH(self) -> None:
        self.close_connection = True
        self._send_error(DomainError(404, "not_found", "Unknown endpoint"))

    def _handle_get(self) -> None:
        split = urlsplit(self.path)
        path = split.path
        store = self.server.store

        if path == "/health":
            self._send_json(200, canonical_json({"status": "ok"}))
            return

        if path == "/_test/export":
            doc = store.export_state()
            self._send_json(200, canonical_json(doc))
            return

        if path == "/exposures":
            caller = self._authenticate()
            self._authorize(caller, {"team", "ops"})
            qs = parse_qs(split.query, keep_blank_values=True)
            allowed_params = {"deployment_id", "limit", "after"}
            for k, v in qs.items():
                if k not in allowed_params:
                    raise ValidationError(f"Unknown query parameter: {k}")
                if len(v) != 1:
                    raise ValidationError(f"Duplicate query parameter: {k}")

            limit = 100
            if "limit" in qs:
                lim_str = qs["limit"][0]
                if not re.match(r"^[0-9]+\Z", lim_str):
                    raise ValidationError("limit must be an integer between 1 and 500")
                limit = int(lim_str)
                if not (1 <= limit <= 500):
                    raise ValidationError("limit must be between 1 and 500")

            after_tuple: Optional[tuple[str, str]] = None
            if "after" in qs:
                after_raw = qs["after"][0]
                parts = after_raw.split("/")
                if len(parts) != 2 or not ID_RE.match(parts[0]) or not ID_RE.match(parts[1]):
                    raise ValidationError("after must be <deployment_id>/<advisory_id>")
                after_tuple = (parts[0], parts[1])

            dep_id = qs["deployment_id"][0] if "deployment_id" in qs else None
            res = store.list_exposures(caller, dep_id, limit, after_tuple)
            self._send_json(200, canonical_json(res))
            return

        if path == "/summary":
            caller = self._authenticate()
            self._authorize(caller, {"ops"})
            res = store.get_summary()
            self._send_json(200, canonical_json(res))
            return

        m = ADVISORY_RE.match(path)
        if m:
            caller = self._authenticate()
            self._authorize(caller, {"ops"})
            adv_id = unquote(m.group(1))
            res = store.get_advisory(adv_id)
            self._send_json(200, canonical_json(res))
            return

        m = DEPLOYMENT_RE.match(path)
        if m:
            caller = self._authenticate()
            self._authorize(caller, {"team", "ops"})
            dep_id = unquote(m.group(1))
            res = store.get_deployment(caller, dep_id)
            self._send_json(200, canonical_json(res))
            return

        raise DomainError(404, "not_found", f"Unknown endpoint: {path}")

    def _handle_post(self) -> None:
        split = urlsplit(self.path)
        path = split.path
        store = self.server.store

        if path == "/_test/reset":
            raw = self._read_body()
            parsed = parse_json_object(raw)
            validated = validate_reset_body(parsed)
            store.reset(validated)
            self._send_no_content()
            return

        if path == "/_test/import":
            raw = self._read_body()
            parsed = parse_json_object(raw)
            validated = validate_export_document(parsed)
            store.import_state(validated)
            self._send_no_content()
            return

        if path == "/tokens":
            caller = self._authenticate()
            self._authorize(caller, {"ops"})
            idem_key = self._require_idempotency_key()
            parsed, body_canonical = self._read_json_body()
            data = validate_token_body(parsed)
            status, resp_body = store.issue_token(caller, idem_key, path, body_canonical, data)
            self._send_json(status, resp_body)
            return

        if path == "/releases":
            caller = self._authenticate()
            self._authorize(caller, {"feed"})
            idem_key = self._require_idempotency_key()
            parsed, body_canonical = self._read_json_body()
            data = validate_release_body(parsed)
            status, resp_body = store.publish_release(caller, idem_key, path, body_canonical, data)
            self._send_json(status, resp_body)
            return

        if path == "/advisories":
            caller = self._authenticate()
            self._authorize(caller, {"feed"})
            idem_key = self._require_idempotency_key()
            parsed, body_canonical = self._read_json_body()
            data = validate_advisory_body(parsed)
            status, resp_body = store.publish_advisory(caller, idem_key, path, body_canonical, data)
            self._send_json(status, resp_body)
            return

        m = ADVISORY_EXPLOITED_RE.match(path)
        if m:
            caller = self._authenticate()
            self._authorize(caller, {"feed"})
            adv_id = unquote(m.group(1))
            store.check_advisory_exists(adv_id)
            idem_key = self._require_idempotency_key()
            parsed, body_canonical = self._read_json_body()
            data = validate_exploited_body(parsed)
            status, resp_body = store.flag_exploited(caller, idem_key, path, body_canonical, adv_id, data)
            self._send_json(status, resp_body)
            return

        m = DEPLOYMENT_SCANS_RE.match(path)
        if m:
            caller = self._authenticate()
            self._authorize(caller, {"scanner"})
            dep_id = unquote(m.group(1))
            store.check_deployment_access(caller, dep_id)
            idem_key = self._require_idempotency_key()
            parsed, body_canonical = self._read_json_body()
            data = validate_scan_body(parsed)
            status, resp_body = store.record_scan(caller, idem_key, path, body_canonical, dep_id, data)
            self._send_json(status, resp_body)
            return

        m = DEPLOYMENT_CHANGES_RE.match(path)
        if m:
            caller = self._authenticate()
            self._authorize(caller, {"ops"})
            dep_id = unquote(m.group(1))
            store.check_deployment_access(caller, dep_id)
            idem_key = self._require_idempotency_key()
            parsed, body_canonical = self._read_json_body()
            data = validate_change_body(parsed)
            status, resp_body = store.change_deployment(caller, idem_key, path, body_canonical, dep_id, data)
            self._send_json(status, resp_body)
            return

        if path == "/plans":
            caller = self._authenticate()
            self._authorize(caller, {"ops"})
            idem_key = self._require_idempotency_key()
            parsed, body_canonical = self._read_json_body()
            data = validate_plan_body(parsed)
            status, resp_body = store.create_plan(caller, idem_key, path, body_canonical, data)
            self._send_json(status, resp_body)
            return

        raise DomainError(404, "not_found", f"Unknown endpoint: {path}")


def main() -> None:
    port_raw = os.environ.get("PORT", "").strip()
    port = int(port_raw) if port_raw else 8080
    db_path = os.environ.get("EXPOSURE_DB_PATH", "").strip() or "./data/exposure.db"

    store = ExposureStore(db_path)
    server = ExposureHTTPServer(("0.0.0.0", port), ExposureHandler, store)

    def _shutdown(signum: int, frame: Any) -> None:
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    try:
        server.serve_forever()
    finally:
        server.server_close()
        store.close()


if __name__ == "__main__":
    main()
