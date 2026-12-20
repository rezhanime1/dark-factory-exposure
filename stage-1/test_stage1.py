import concurrent.futures
import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any, Optional


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ExposureClient:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port

    def request(
        self,
        method: str,
        path: str,
        body: Any = None,
        token: Optional[str] = None,
        idem_key: Optional[str] = None,
        raw_body: Optional[bytes] = None,
        extra_headers: Optional[dict[str, str]] = None,
    ) -> tuple[int, Any]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if idem_key is not None:
            headers["Idempotency-Key"] = idem_key
        if extra_headers:
            headers.update(extra_headers)

        payload: Optional[bytes] = None
        if raw_body is not None:
            payload = raw_body
            headers.setdefault("Content-Type", "application/json")
        elif body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")

        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            if not raw:
                return resp.status, None
            return resp.status, json.loads(raw.decode("utf-8"))
        finally:
            conn.close()


class Stage1IntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp(prefix="exposure_stage1_test_")
        self.db_path = os.path.join(self.tmpdir, "data", "exposure.db")
        self.port = find_free_port()
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self.client = ExposureClient("127.0.0.1", self.port)
        self._start_server()

    def tearDown(self) -> None:
        self._stop_server()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _start_server(self) -> None:
        env = os.environ.copy()
        env["PORT"] = str(self.port)
        env["EXPOSURE_DB_PATH"] = self.db_path
        server_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "server.py")
        self.proc = subprocess.Popen(
            [sys.executable, "-u", server_py],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                out, err = self.proc.communicate()
                raise RuntimeError(f"Server exited early: {out.decode()} {err.decode()}")
            try:
                status, data = self.client.request("GET", "/health")
                if status == 200:
                    return
            except Exception:
                time.sleep(0.03)
        raise RuntimeError("Server did not become healthy in time")

    def _stop_server(self, sigkill: bool = False) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None:
            if sigkill:
                self.proc.kill()
            else:
                self.proc.terminate()
            self.proc.wait(timeout=5)
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()
        self.proc = None

    def _default_reset(self) -> None:
        status, body = self.client.request(
            "POST",
            "/_test/reset",
            body={
                "teams": [
                    {"team_id": "t1", "token": "tok-t1"},
                    {"team_id": "t2", "token": "tok-t2"},
                ],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                    {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                ],
                "feed_token": "tok-feed",
                "scanner_token": "tok-scanner",
                "ops_token": "tok-ops",
            },
        )
        self.assertEqual(status, 204, body)
        self.assertIsNone(body)

    def test_health_and_reset_validation(self) -> None:
        status, data = self.client.request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "ok")

        self._default_reset()

        # Invalid resets must return 422 and NOT wipe existing state
        status, _ = self.client.request(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 1},
            token="tok-feed",
            idem_key="rel-1",
        )
        self.assertEqual(status, 201)

        bad_resets = [
            {},
            {
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]}],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]}],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 0]}],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "dup"}],
                "deployments": [],
                "feed_token": "dup",
                "scanner_token": "s",
                "ops_token": "o",
            },
            {
                "teams": [{"team_id": "t1", "token": "t"}],
                "deployments": [{"deployment_id": "d1", "team_id": "missing", "criticality": 3, "windows": [0]}],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
        ]
        for bad in bad_resets:
            st, err = self.client.request("POST", "/_test/reset", body=bad)
            self.assertEqual(st, 422, bad)
            self.assertEqual(err["error"]["code"], "validation_failed")

        # Existing state intact
        st, summary = self.client.request("GET", "/summary", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertEqual(summary["day"], 1)

    def test_check_ordering_and_strict_validation(self) -> None:
        self._default_reset()

        # 1. Token -> 401 before anything else (even unknown path id + bad body)
        st, err = self.client.request("POST", "/deployments/unknown/scans", raw_body=b"{bad")
        self.assertEqual(st, 401)
        self.assertEqual(err["error"]["code"], "unauthenticated")

        # 2. Role -> 403 before path id & body
        st, err = self.client.request(
            "POST",
            "/deployments/unknown/scans",
            raw_body=b"{bad",
            token="tok-feed",
        )
        self.assertEqual(st, 403)
        self.assertEqual(err["error"]["code"], "forbidden")

        # Team cannot access another team's deployment -> 404 (not 403!)
        st, err = self.client.request("GET", "/deployments/d2", token="tok-t1")
        self.assertEqual(st, 404)
        self.assertEqual(err["error"]["code"], "not_found")

        # 3. Path id -> 404 before body / missing Idempotency-Key
        st, err = self.client.request(
            "POST",
            "/deployments/unknown/scans",
            raw_body=b"{bad",
            token="tok-scanner",
        )
        self.assertEqual(st, 404)
        self.assertEqual(err["error"]["code"], "not_found")

        # 4. Body & Idempotency-Key -> 422 before repeated key & stale_time
        st, _ = self.client.request(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 10},
            token="tok-feed",
            idem_key="k1",
        )
        self.assertEqual(st, 201)

        # Missing Idempotency-Key
        st, err = self.client.request(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.1", "day": 1},
            token="tok-feed",
        )
        self.assertEqual(st, 422)
        self.assertEqual(err["error"]["code"], "validation_failed")

        # Key > 200 chars
        st, err = self.client.request(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.1", "day": 11},
            token="tok-feed",
            idem_key="x" * 201,
        )
        self.assertEqual(st, 422)

        # NaN / Infinity / bool-as-int / extra field / leading zero version
        for raw in (
            b'{"package":"libz","version":"1.0.1","day":NaN}',
            b'{"package":"libz","version":"1.0.1","day":Infinity}',
            b'{"package":"libz","version":"1.0.1","day":true}',
            b'{"package":"libz","version":"1.0.1","day":10.0}',
            b'{"package":"libz","version":"01.0.1","day":10}',
            b'{"package":"libz","version":"1.0.1","day":10,"extra":1}',
        ):
            st, err = self.client.request(
                "POST",
                "/releases",
                raw_body=raw,
                token="tok-feed",
                idem_key="k1",  # even reusing k1, step 4 (422) must happen BEFORE step 5!
            )
            self.assertEqual(st, 422, raw)
            self.assertEqual(err["error"]["code"], "validation_failed")

        # 5. Repeated key BEFORE stale_time: retry k1 with day 10 (equal) or even after day rises
        st, _ = self.client.request(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.1", "day": 20},
            token="tok-feed",
            idem_key="k2",
        )
        self.assertEqual(st, 201)

        # Retry k1 (day=10 < highest_day=20) -> must replay 201, NOT 409 stale_time!
        st, replay = self.client.request(
            "POST",
            "/releases",
            body={"day": 10, "version": "1.0.0", "package": "libz"},
            token="tok-feed",
            idem_key="k1",
        )
        self.assertEqual(st, 201)
        self.assertEqual(replay["release"]["version"], "1.0.0")

        # Reuse k1 with different body -> 409 idempotency_key_reuse (before stale_time)
        st, err = self.client.request(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.2", "day": 5},
            token="tok-feed",
            idem_key="k1",
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "idempotency_key_reuse")

        # 6. stale_time BEFORE state preconditions (e.g. already_released on day < 20)
        st, err = self.client.request(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 15},
            token="tok-feed",
            idem_key="k-stale",
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "stale_time")

        # Retrying k-stale even after day >= 20 must return the stored 409 stale_time refusal!
        st, err = self.client.request(
            "POST",
            "/releases",
            body={"package": "libz", "version": "1.0.0", "day": 15},
            token="tok-feed",
            idem_key="k-stale",
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "stale_time")

    def test_tokens_rotation_and_idempotency_across_rotation_and_sigkill(self) -> None:
        self._default_reset()

        # Feed publishes release with key f-1
        st, body = self.client.request(
            "POST",
            "/releases",
            body={"package": "openssl", "version": "3.0.0", "day": 5},
            token="tok-feed",
            idem_key="f-1",
        )
        self.assertEqual(st, 201)

        # Ops rotates feed token
        st, tok_resp = self.client.request(
            "POST",
            "/tokens",
            body={"role": "feed", "token": "tok-feed-v2", "day": 6},
            token="tok-ops",
            idem_key="op-tok-1",
        )
        self.assertEqual(st, 200)
        self.assertEqual(tok_resp, {"token": {"role": "feed", "day": 6}})

        # Old token is now 401
        st, err = self.client.request(
            "POST",
            "/releases",
            body={"package": "openssl", "version": "3.0.1", "day": 6},
            token="tok-feed",
            idem_key="f-2",
        )
        self.assertEqual(st, 401)

        # Cannot reuse old token or any active token -> 409 token_taken
        for bad_tok, key in (("tok-feed", "op-tok-2"), ("tok-feed-v2", "op-tok-3"), ("tok-ops", "op-tok-4")):
            st, err = self.client.request(
                "POST",
                "/tokens",
                body={"role": "scanner", "token": bad_tok, "day": 7},
                token="tok-ops",
                idem_key=key,
            )
            self.assertEqual(st, 409)
            self.assertEqual(err["error"]["code"], "token_taken")

        # Unknown team_id -> 404 not_found
        st, err = self.client.request(
            "POST",
            "/tokens",
            body={"team_id": "no-such-team", "token": "tok-new", "day": 7},
            token="tok-ops",
            idem_key="op-tok-404",
        )
        self.assertEqual(st, 404)
        self.assertEqual(err["error"]["code"], "not_found")

        # Invalid role ("ops") -> 422
        st, err = self.client.request(
            "POST",
            "/tokens",
            body={"role": "ops", "token": "tok-ops-2", "day": 7},
            token="tok-ops",
            idem_key="op-tok-bad",
        )
        self.assertEqual(st, 422)

        # Rotate team t1 token
        st, tok_resp = self.client.request(
            "POST",
            "/tokens",
            body={"team_id": "t1", "token": "tok-t1-v2", "day": 8},
            token="tok-ops",
            idem_key="op-tok-t1",
        )
        self.assertEqual(st, 200)
        self.assertEqual(tok_resp, {"token": {"team_id": "t1", "day": 8}})

        # SIGKILL server and restart!
        self._stop_server(sigkill=True)
        self._start_server()

        # Verify new feed token replays f-1 (idempotency scoped to caller, across token rotation & SIGKILL)
        st, replay = self.client.request(
            "POST",
            "/releases",
            body={"package": "openssl", "version": "3.0.0", "day": 5},
            token="tok-feed-v2",
            idem_key="f-1",
        )
        self.assertEqual(st, 201)
        self.assertEqual(replay["release"]["version"], "3.0.0")

        # Verify old tok-feed is still 401 and old tok-feed cannot be claimed after restart
        st, _ = self.client.request(
            "POST",
            "/tokens",
            body={"role": "scanner", "token": "tok-feed", "day": 9},
            token="tok-ops",
            idem_key="op-tok-after-kill",
        )
        self.assertEqual(st, 409)

        # Verify t1 new token reads d1, old token is 401
        st, _ = self.client.request("GET", "/deployments/d1", token="tok-t1")
        self.assertEqual(st, 401)
        st, dep = self.client.request("GET", "/deployments/d1", token="tok-t1-v2")
        self.assertEqual(st, 200)
        self.assertEqual(dep["deployment"]["deployment_id"], "d1")

    def test_exposures_lifecycle_changes_and_pagination(self) -> None:
        self._default_reset()

        # Release libz 1.0.0, 1.1.0, 1.2.0
        for idx, ver in enumerate(("1.0.0", "1.1.0", "1.2.0")):
            st, _ = self.client.request(
                "POST",
                "/releases",
                body={"package": "libz", "version": ver, "day": 1},
                token="tok-feed",
                idem_key=f"rel-{idx}",
            )
            self.assertEqual(st, 201)

        # Advisory A1 published before scan (sev 80 -> +30 fix_by)
        st, adv1 = self.client.request(
            "POST",
            "/advisories",
            body={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 80,
                "likelihood": 500,
                "day": 2,
            },
            token="tok-feed",
            idem_key="adv-1",
        )
        self.assertEqual(st, 201)
        self.assertEqual(adv1["advisory"]["exploited_day"], None)

        # Scan d1 running libz 1.0.0 on day 4 -> opens A1 with fix_by = 4 + 30 = 34
        st, dep1 = self.client.request(
            "POST",
            "/deployments/d1/scans",
            body={"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
            token="tok-scanner",
            idem_key="scan-1",
        )
        self.assertEqual(st, 200)
        self.assertEqual(dep1["deployment"]["last_scan_day"], 4)

        # Publish advisory A2 on day 5 (sev 95 -> +7 fix_by = 12) while d1 already runs 1.0.0!
        st, _ = self.client.request(
            "POST",
            "/advisories",
            body={
                "advisory_id": "A2",
                "package": "libz",
                "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                "severity": 95,
                "likelihood": 900,
                "day": 5,
            },
            token="tok-feed",
            idem_key="adv-2",
        )
        self.assertEqual(st, 201)

        # Scan d1 upgrading to 1.1.0 on day 6:
        # - A2 (fixed 1.1.0) closes!
        # - A1 (fixed 1.2.0) stays open with version updated to 1.1.0 and fix_by STILL 34!
        st, _ = self.client.request(
            "POST",
            "/deployments/d1/scans",
            body={"day": 6, "packages": [{"package": "libz", "version": "1.1.0"}]},
            token="tok-scanner",
            idem_key="scan-2",
        )
        self.assertEqual(st, 200)

        # Change d1 criticality to 5 on day 7 -> must NOT alter A1's fix_by (34)
        st, ch = self.client.request(
            "POST",
            "/deployments/d1/changes",
            body={"day": 7, "criticality": 5},
            token="tok-ops",
            idem_key="chg-1",
        )
        self.assertEqual(st, 200)
        self.assertEqual(ch["deployment"]["criticality"], 5)

        # Flag A1 exploited on day 8
        st, exp_adv = self.client.request(
            "POST",
            "/advisories/A1/exploited",
            body={"day": 8},
            token="tok-feed",
            idem_key="exp-1",
        )
        self.assertEqual(st, 200)
        self.assertEqual(exp_adv["advisory"]["exploited_day"], 8)

        # Duplicate exploited -> 409 already_exploited
        st, err = self.client.request(
            "POST",
            "/advisories/A1/exploited",
            body={"day": 8},
            token="tok-feed",
            idem_key="exp-2",
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "already_exploited")

        # Check exposure on d1
        st, exps = self.client.request("GET", "/exposures", token="tok-t1")
        self.assertEqual(st, 200)
        self.assertEqual(len(exps["exposures"]), 1)
        e = exps["exposures"][0]
        self.assertEqual(e["version"], "1.1.0")
        self.assertEqual(e["opened_day"], 4)
        self.assertEqual(e["fix_by"], 34)
        self.assertTrue(e["exploited"])
        self.assertFalse(e["overdue"])

        # Summary weight on day 8: crit(5) * sev(80) * exploited(10) * overdue(1) = 4000
        st, summary = self.client.request("GET", "/summary", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertEqual(
            summary,
            {"day": 8, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 4000},
        )

        # Scan d2 with 1.0.0 on day 35 -> d1's A1 becomes overdue (35 > 34), d2 opens A1 (fix_by 65) and A2 (fix_by 42)
        st, _ = self.client.request(
            "POST",
            "/deployments/d2/scans",
            body={"day": 35, "packages": [{"package": "libz", "version": "1.0.0"}]},
            token="tok-scanner",
            idem_key="scan-d2",
        )
        self.assertEqual(st, 200)

        # Test pagination & team scoping on GET /exposures
        st, page1 = self.client.request("GET", "/exposures?limit=2", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertTrue(page1["has_more"])
        self.assertEqual([(x["deployment_id"], x["advisory_id"]) for x in page1["exposures"]], [("d1", "A1"), ("d2", "A1")])

        st, page2 = self.client.request("GET", "/exposures?limit=2&after=d2/A1", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertFalse(page2["has_more"])
        self.assertEqual([(x["deployment_id"], x["advisory_id"]) for x in page2["exposures"]], [("d2", "A2")])

        # Team t1 cannot filter by d2 -> 404
        st, err = self.client.request("GET", "/exposures?deployment_id=d2", token="tok-t1")
        self.assertEqual(st, 404)

        # Invalid limit / after -> 422
        for bad_q in ("limit=0", "limit=501", "after=bad", "after=d1/a/b", "unknown=1"):
            st, err = self.client.request("GET", f"/exposures?{bad_q}", token="tok-ops")
            self.assertEqual(st, 422, bad_q)

        # Re-open closed exposure: scan d1 empty on day 36, then 1.0.0 on day 37 -> NEW exposure opened_day=37, fix_by=67
        st, _ = self.client.request(
            "POST",
            "/deployments/d1/scans",
            body={"day": 36, "packages": []},
            token="tok-scanner",
            idem_key="scan-clear",
        )
        self.assertEqual(st, 200)
        st, _ = self.client.request(
            "POST",
            "/deployments/d1/scans",
            body={"day": 37, "packages": [{"package": "libz", "version": "1.0.0"}]},
            token="tok-scanner",
            idem_key="scan-reopen",
        )
        self.assertEqual(st, 200)
        st, d1_exps = self.client.request("GET", "/exposures?deployment_id=d1", token="tok-t1")
        self.assertEqual(st, 200)
        self.assertEqual(len(d1_exps["exposures"]), 2)
        self.assertEqual(d1_exps["exposures"][0]["opened_day"], 37)
        self.assertEqual(d1_exps["exposures"][0]["fix_by"], 67)

    def test_planner_rules_export_import_and_quarter_loss(self) -> None:
        self._default_reset()

        # Create releases: libz 1.0.0, 1.1.0, 1.2.0 and curl 1.0.0, 1.1.0
        for i, (pkg, ver) in enumerate(
            [
                ("libz", "1.0.0"),
                ("libz", "1.1.0"),
                ("libz", "1.2.0"),
                ("curl", "1.0.0"),
                ("curl", "1.1.0"),
            ]
        ):
            st, _ = self.client.request(
                "POST",
                "/releases",
                body={"package": pkg, "version": ver, "day": 0},
                token="tok-feed",
                idem_key=f"r-{i}",
            )
            self.assertEqual(st, 201)

        # Advisories:
        # A-libz-1: [1.0.0, 1.1.0) sev 50
        # A-libz-2: [1.0.0, 1.2.0) sev 90
        # A-curl:   [1.0.0, 1.1.0) sev 40
        for i, (aid, pkg, fixed, sev) in enumerate(
            [
                ("A-libz-1", "libz", "1.1.0", 50),
                ("A-libz-2", "libz", "1.2.0", 90),
                ("A-curl", "curl", "1.1.0", 40),
            ]
        ):
            st, _ = self.client.request(
                "POST",
                "/advisories",
                body={
                    "advisory_id": aid,
                    "package": pkg,
                    "ranges": [{"introduced": "1.0.0", "fixed": fixed}],
                    "severity": sev,
                    "likelihood": 100,
                    "day": 0,
                },
                token="tok-feed",
                idem_key=f"a-{i}",
            )
            self.assertEqual(st, 201)

        # d1 (windows [0, 3], crit 3) runs libz 1.0.0 and curl 1.0.0
        # d2 (windows [0..6], crit 5) runs libz 1.0.0
        st, _ = self.client.request(
            "POST",
            "/deployments/d1/scans",
            body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "curl", "version": "1.0.0"}]},
            token="tok-scanner",
            idem_key="s-d1",
        )
        self.assertEqual(st, 200)
        st, _ = self.client.request(
            "POST",
            "/deployments/d2/scans",
            body={"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
            token="tok-scanner",
            idem_key="s-d2",
        )
        self.assertEqual(st, 200)

        # Plan on day 0 with slots=1:
        # d2 has today weight 5*(50+90)=700, gap=1 -> window_weight = 700
        # d1 has today weight 3*(50+90)=420, gap=3 -> window_weight = 3*420 = 1260 > 700!
        # Furthermore, target_version for libz MUST be 1.2.0 (closes BOTH A-libz-1 and A-libz-2) rather than 1.1.0!
        st, plan0 = self.client.request(
            "POST",
            "/plans",
            body={"day": 0, "slots": 1},
            token="tok-ops",
            idem_key="plan-0",
        )
        self.assertEqual(st, 201)
        self.assertEqual(
            plan0["plan"]["upgrades"],
            [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}],
        )

        # Plan cannot be asked twice for day 0 -> 409 already_planned
        st, err = self.client.request(
            "POST",
            "/plans",
            body={"day": 0, "slots": 1},
            token="tok-ops",
            idem_key="plan-0-dup",
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "already_planned")

        # Export -> Reset -> Import round-trip
        st, exported = self.client.request("GET", "/_test/export")
        self.assertEqual(st, 200)
        self.assertEqual(exported["format"], "exposure-stage1-export-v1")

        # Invalid import rejects with 422 and preserves state
        bad_doc = dict(exported)
        bad_doc["format"] = "wrong-format"
        st, err = self.client.request("POST", "/_test/import", body=bad_doc)
        self.assertEqual(st, 422)
        self.assertEqual(err["error"]["code"], "validation_failed")

        # Reset wipes state
        self._default_reset()
        st, summary_after_reset = self.client.request("GET", "/summary", token="tok-ops")
        self.assertEqual(summary_after_reset["open_exposures"], 0)

        # Import restores exact state
        st, imp_res = self.client.request("POST", "/_test/import", body=exported)
        self.assertEqual(st, 204)
        self.assertIsNone(imp_res)

        st, re_exported = self.client.request("GET", "/_test/export")
        self.assertEqual(st, 200)
        self.assertEqual(re_exported, exported)

        # After import, retrying plan-0 still replays 201 and day 0 still 409 already_planned
        st, replay = self.client.request(
            "POST",
            "/plans",
            body={"day": 0, "slots": 1},
            token="tok-ops",
            idem_key="plan-0",
        )
        self.assertEqual(st, 201)
        self.assertEqual(replay, plan0)

    def test_concurrency_50_in_flight_and_scale_latency(self) -> None:
        # Worst-case-like scale setup: 20 teams, 300 deployments, 100 packages, 3000 releases, 600 advisories, 30 pkgs/dep
        teams = [{"team_id": f"t{i:02d}", "token": f"tok-t{i:02d}"} for i in range(20)]
        deployments = [
            {
                "deployment_id": f"d{i:03d}",
                "team_id": f"t{i % 20:02d}",
                "criticality": (i % 5) + 1,
                "windows": [i % 7, (i + 3) % 7],
            }
            for i in range(300)
        ]
        st, _ = self.client.request(
            "POST",
            "/_test/reset",
            body={
                "teams": teams,
                "deployments": deployments,
                "feed_token": "tok-feed",
                "scanner_token": "tok-scanner",
                "ops_token": "tok-ops",
            },
        )
        self.assertEqual(st, 204)

        # Build a realistic full-scale export document to import quickly (testing import within 10s limit too!)
        releases = []
        for p in range(100):
            for v in range(30):
                releases.append({"package": f"pkg-{p:03d}", "version": f"1.{v}.0", "day": 0})
        advisories = []
        for a in range(600):
            p = a % 100
            advisories.append(
                {
                    "advisory_id": f"ADV-{a:04d}",
                    "package": f"pkg-{p:03d}",
                    "ranges": [{"introduced": "1.0.0", "fixed": f"1.{(a % 25) + 2}.0"}],
                    "severity": 50 + (a % 51),
                    "likelihood": 100,
                    "published_day": 0,
                    "exploited_day": None,
                }
            )
        # Import empty exposures first, then test 50-way concurrent scans, reads, and plan!
        # Actually let's compute exposures via 300 scans (50 concurrent threads) and measure!
        st, exp_doc = self.client.request("GET", "/_test/export")
        self.assertEqual(st, 200)
        exp_doc["releases"] = releases
        exp_doc["advisories"] = advisories

        t0 = time.time()
        st, _ = self.client.request("POST", "/_test/import", body=exp_doc)
        import_elapsed = time.time() - t0
        self.assertEqual(st, 204)
        self.assertLess(import_elapsed, 5.0, f"Import took too long: {import_elapsed:.2f}s")

        # 50-way concurrent scans across 100 deployments (each running 30 packages)
        def do_scan(idx: int) -> tuple[int, float]:
            pkgs = [{"package": f"pkg-{(idx + j) % 100:03d}", "version": "1.0.0"} for j in range(30)]
            s_t = time.time()
            code, _ = self.client.request(
                "POST",
                f"/deployments/d{idx:03d}/scans",
                body={"day": 1, "packages": pkgs},
                token="tok-scanner",
                idem_key=f"conc-scan-{idx}",
            )
            return code, time.time() - s_t

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(do_scan, range(300)))
        for code, elapsed in results:
            self.assertEqual(code, 200)
        max_scan_lat = max(e for _, e in results)

        # 50-way concurrent mixed reads + idempotent retries
        def do_read(idx: int) -> int:
            if idx % 3 == 0:
                c, _ = self.client.request("GET", "/summary", token="tok-ops")
            elif idx % 3 == 1:
                c, _ = self.client.request("GET", "/exposures?limit=100", token="tok-ops")
            else:
                c, _ = self.client.request(
                    "GET",
                    f"/deployments/d{idx % 300:03d}",
                    token=f"tok-t{(idx % 300) % 20:02d}",
                )
            return c

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            read_codes = list(pool.map(do_read, range(100)))
        self.assertTrue(all(c == 200 for c in read_codes))

        # Measure full-scale POST /plans latency (300 deployments * 30 packages, 3000 releases, 600 advisories)
        t_plan = time.time()
        st, plan_res = self.client.request(
            "POST",
            "/plans",
            body={"day": 2, "slots": 50},
            token="tok-ops",
            idem_key="scale-plan",
        )
        plan_elapsed = time.time() - t_plan
        self.assertEqual(st, 201)
        self.assertEqual(len(plan_res["plan"]["upgrades"]), 50)
        self.assertLess(plan_elapsed, 0.5, f"Plan took too long: {plan_elapsed:.3f}s")
        print(
            f"[SCALE BENCH] import={import_elapsed:.3f}s, max_50way_scan_wait={max_scan_lat:.3f}s, plan={plan_elapsed:.3f}s",
            flush=True,
        )

    def test_edge_cases_and_quarter_loss_comparison(self) -> None:
        self._default_reset()

        # Severity tiers (+7, +30, +90, +180) and version boundary 1.9.0 vs 1.10.0 and 9-digit limit
        for i, ver in enumerate(("1.9.0", "1.10.0", "999999999.0.0")):
            st, _ = self.client.request(
                "POST",
                "/releases",
                body={"package": "pkg-a", "version": ver, "day": 0},
                token="tok-feed",
                idem_key=f"ver-{i}",
            )
            self.assertEqual(st, 201)

        # 10-digit version rejected, introduced >= fixed rejected
        for bad_ver in ("1000000000.0.0", "1.02.0", "1.0", "v1.0.0"):
            st, _ = self.client.request(
                "POST",
                "/releases",
                body={"package": "pkg-a", "version": bad_ver, "day": 0},
                token="tok-feed",
                idem_key=f"bad-ver-{bad_ver}",
            )
            self.assertEqual(st, 422, bad_ver)

        st, _ = self.client.request(
            "POST",
            "/advisories",
            body={
                "advisory_id": "BAD-RNG",
                "package": "pkg-a",
                "ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}],
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            },
            token="tok-feed",
            idem_key="bad-rng",
        )
        self.assertEqual(st, 422)

        # Four advisories with severities 90 (+7), 70 (+30), 40 (+90), 39 (+180)
        for idx, (aid, sev) in enumerate([("S90", 90), ("S70", 70), ("S40", 40), ("S39", 39)]):
            st, _ = self.client.request(
                "POST",
                "/advisories",
                body={
                    "advisory_id": aid,
                    "package": "pkg-a",
                    "ranges": [{"introduced": "1.9.0", "fixed": "1.10.0"}],
                    "severity": sev,
                    "likelihood": 100,
                    "day": 1,
                },
                token="tok-feed",
                idem_key=f"adv-{aid}",
            )
            self.assertEqual(st, 201)

        # Duplicate package in scan -> 422; unknown_release -> 409 (and persisted in idempotency)
        st, _ = self.client.request(
            "POST",
            "/deployments/d1/scans",
            body={
                "day": 2,
                "packages": [
                    {"package": "pkg-a", "version": "1.9.0"},
                    {"package": "pkg-a", "version": "1.10.0"},
                ],
            },
            token="tok-scanner",
            idem_key="dup-pkg",
        )
        self.assertEqual(st, 422)

        st, err = self.client.request(
            "POST",
            "/deployments/d1/scans",
            body={"day": 2, "packages": [{"package": "pkg-a", "version": "2.0.0"}]},
            token="tok-scanner",
            idem_key="unk-rel",
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "unknown_release")

        # Cross-path idempotency reuse: same caller (scanner), same key ("unk-rel"), different path (/deployments/d2/scans)
        st, err = self.client.request(
            "POST",
            "/deployments/d2/scans",
            body={"day": 2, "packages": [{"package": "pkg-a", "version": "2.0.0"}]},
            token="tok-scanner",
            idem_key="unk-rel",
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "idempotency_key_reuse")

        # Valid scan on d1 on day 2
        st, _ = self.client.request(
            "POST",
            "/deployments/d1/scans",
            body={"day": 2, "packages": [{"package": "pkg-a", "version": "1.9.0"}]},
            token="tok-scanner",
            idem_key="scan-d1-ok",
        )
        self.assertEqual(st, 200)

        # Verify fix_by values for each severity tier
        st, exps = self.client.request("GET", "/exposures?deployment_id=d1", token="tok-t1")
        self.assertEqual(st, 200)
        fix_by_map = {e["advisory_id"]: e["fix_by"] for e in exps["exposures"]}
        self.assertEqual(fix_by_map, {"S39": 182, "S40": 92, "S70": 32, "S90": 9})

        # Deployment changes validation & effect on windows
        st, _ = self.client.request(
            "POST",
            "/deployments/d1/changes",
            body={"day": 2},
            token="tok-ops",
            idem_key="chg-empty",
        )
        self.assertEqual(st, 422)

        # Change d1 windows to [2] only, then SIGKILL and verify persistence of everything
        st, _ = self.client.request(
            "POST",
            "/deployments/d1/changes",
            body={"day": 2, "windows": [2]},
            token="tok-ops",
            idem_key="chg-win",
        )
        self.assertEqual(st, 200)

        # slots=0 plan on day 2 returns empty upgrades
        st, pl = self.client.request(
            "POST",
            "/plans",
            body={"day": 2, "slots": 0},
            token="tok-ops",
            idem_key="plan-zero",
        )
        self.assertEqual(st, 201)
        self.assertEqual(pl["plan"]["upgrades"], [])

        # SIGKILL restart check
        self._stop_server(sigkill=True)
        self._start_server()

        st, dep_after = self.client.request("GET", "/deployments/d1", token="tok-t1")
        self.assertEqual(st, 200)
        self.assertEqual(dep_after["deployment"]["windows"], [2])
        st, plan_replay = self.client.request(
            "POST",
            "/plans",
            body={"day": 2, "slots": 0},
            token="tok-ops",
            idem_key="plan-zero",
        )
        self.assertEqual(st, 201)
        self.assertEqual(plan_replay["plan"]["upgrades"], [])

        # Multi-day quarter loss verification:
        # Compare our planner vs naive policy (lexicographically first valid upgrade) over 7 days
        self.client.request(
            "POST",
            "/_test/reset",
            body={
                "teams": [{"team_id": "t1", "token": "t1"}],
                "deployments": [
                    {"deployment_id": "d-rare", "team_id": "t1", "criticality": 4, "windows": [0]},
                    {"deployment_id": "d-daily", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                ],
                "feed_token": "f",
                "scanner_token": "s",
                "ops_token": "o",
            },
        )
        for i, ver in enumerate(("1.0.0", "1.1.0", "1.2.0")):
            self.client.request("POST", "/releases", body={"package": "app", "version": ver, "day": 0}, token="f", idem_key=f"qrel-{i}")
        self.client.request(
            "POST",
            "/advisories",
            body={"advisory_id": "QA1", "package": "app", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 80, "likelihood": 100, "day": 0},
            token="f",
            idem_key="qadv-1",
        )
        self.client.request("POST", "/deployments/d-rare/scans", body={"day": 0, "packages": [{"package": "app", "version": "1.0.0"}]}, token="s", idem_key="qs1")
        self.client.request("POST", "/deployments/d-daily/scans", body={"day": 0, "packages": [{"package": "app", "version": "1.0.0"}]}, token="s", idem_key="qs2")

        # Day 0 with slots=1:
        # Naive picking highest today's weight picks d-daily (5*80=400 vs 4*80=320), leaving d-rare exposed for 7 days -> loss = 7*320 = 2240.
        # Our window-gap-aware planner sees d-rare's next window is +7 (saves 7*320=2240) vs d-daily's +1 (saves 400),
        # so it upgrades d-rare on day 0 and d-daily on day 1 -> total loss = 1*400 = 400 << 2240!
        st, qplan0 = self.client.request("POST", "/plans", body={"day": 0, "slots": 1}, token="o", idem_key="qp0")
        self.assertEqual(st, 201)
        self.assertEqual(qplan0["plan"]["upgrades"], [{"deployment_id": "d-rare", "package": "app", "version": "1.2.0"}])


if __name__ == "__main__":
    unittest.main(verbosity=2)
