import json
import os
import sqlite3
import threading
from typing import Any, Optional

from validation import (
    EXPORT_FORMAT,
    canonical_json,
    fix_window,
    parse_version,
    version_in_ranges,
)


class DomainError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def to_body(self) -> str:
        return canonical_json({"error": {"code": self.code, "message": self.message}})


class ExposureStore:
    def __init__(self, db_path: str):
        self.db_path = db_path
        db_dir = os.path.dirname(os.path.abspath(db_path))
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(db_path, isolation_level=None, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute("PRAGMA temp_store=MEMORY")
        self._init_schema()

        # In-memory state mirror
        self.highest_day: int = 0
        self.token_to_caller: dict[str, str] = {}
        self.caller_to_token: dict[str, str] = {}
        self.used_tokens: set[str] = set()
        self.teams: set[str] = set()
        self.deployments: dict[str, dict[str, Any]] = {}
        self.releases: dict[tuple[str, str], int] = {}
        self.releases_by_pkg: dict[str, list[tuple[tuple[int, int, int], str]]] = {}
        self.advisories: dict[str, dict[str, Any]] = {}
        self.advisories_by_pkg: dict[str, list[str]] = {}
        self.exposures: dict[tuple[str, str], dict[str, Any]] = {}
        self.exposures_by_dep_pkg: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
        self.plans: dict[int, dict[str, Any]] = {}
        self.idempotency: dict[tuple[str, str], dict[str, Any]] = {}

        self._load_from_db()

    def close(self) -> None:
        with self.lock:
            self.conn.close()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tokens (
                caller TEXT PRIMARY KEY,
                token TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS used_tokens (
                token TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS teams (
                team_id TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS deployments (
                deployment_id TEXT PRIMARY KEY,
                team_id TEXT NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL,
                last_scan_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS deployment_packages (
                deployment_id TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                PRIMARY KEY (deployment_id, package)
            );
            CREATE TABLE IF NOT EXISTS releases (
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL,
                PRIMARY KEY (package, version)
            );
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id TEXT PRIMARY KEY,
                package TEXT NOT NULL,
                ranges_json TEXT NOT NULL,
                severity INTEGER NOT NULL,
                likelihood INTEGER NOT NULL,
                published_day INTEGER NOT NULL,
                exploited_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS exposures (
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                opened_day INTEGER NOT NULL,
                fix_by INTEGER NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id)
            );
            CREATE TABLE IF NOT EXISTS plans (
                day INTEGER PRIMARY KEY,
                slots INTEGER NOT NULL,
                upgrades_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS idempotency_records (
                caller TEXT NOT NULL,
                idem_key TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                body_canonical TEXT NOT NULL,
                status INTEGER NOT NULL,
                response_body TEXT NOT NULL,
                PRIMARY KEY (caller, idem_key)
            );
            """
        )

    def _clear_memory(self) -> None:
        self.highest_day = 0
        self.token_to_caller.clear()
        self.caller_to_token.clear()
        self.used_tokens.clear()
        self.teams.clear()
        self.deployments.clear()
        self.releases.clear()
        self.releases_by_pkg.clear()
        self.advisories.clear()
        self.advisories_by_pkg.clear()
        self.exposures.clear()
        self.exposures_by_dep_pkg.clear()
        self.plans.clear()
        self.idempotency.clear()

    def _load_from_db(self) -> None:
        with self.lock:
            self._clear_memory()
            row = self.conn.execute("SELECT v FROM meta WHERE k = 'highest_day'").fetchone()
            self.highest_day = int(row[0]) if row else 0

            for caller, token in self.conn.execute("SELECT caller, token FROM tokens"):
                self.caller_to_token[caller] = token
                self.token_to_caller[token] = caller

            for (token,) in self.conn.execute("SELECT token FROM used_tokens"):
                self.used_tokens.add(token)

            for (team_id,) in self.conn.execute("SELECT team_id FROM teams"):
                self.teams.add(team_id)

            for did, tid, crit, wins_json, last_scan in self.conn.execute(
                "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day FROM deployments"
            ):
                wins = json.loads(wins_json)
                self.deployments[did] = {
                    "deployment_id": did,
                    "team_id": tid,
                    "criticality": crit,
                    "windows": wins,
                    "windows_set": set(wins),
                    "packages": {},
                    "last_scan_day": last_scan,
                }

            for did, pkg, ver in self.conn.execute(
                "SELECT deployment_id, package, version FROM deployment_packages"
            ):
                self.deployments[did]["packages"][pkg] = ver

            for pkg, ver, day in self.conn.execute("SELECT package, version, day FROM releases"):
                self.releases[(pkg, ver)] = day
                self.releases_by_pkg.setdefault(pkg, []).append((parse_version(ver), ver))
            for pkg in self.releases_by_pkg:
                self.releases_by_pkg[pkg].sort(key=lambda x: x[0])

            for aid, pkg, ranges_json, sev, lik, pub_day, exp_day in self.conn.execute(
                "SELECT advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day FROM advisories"
            ):
                ranges = json.loads(ranges_json)
                compiled = [
                    {
                        "introduced": r["introduced"],
                        "fixed": r["fixed"],
                        "introduced_tuple": parse_version(r["introduced"]) if r["introduced"] is not None else None,
                        "fixed_tuple": parse_version(r["fixed"]) if r["fixed"] is not None else None,
                    }
                    for r in ranges
                ]
                self.advisories[aid] = {
                    "advisory_id": aid,
                    "package": pkg,
                    "ranges": ranges,
                    "compiled_ranges": compiled,
                    "severity": sev,
                    "likelihood": lik,
                    "published_day": pub_day,
                    "exploited_day": exp_day,
                }
                self.advisories_by_pkg.setdefault(pkg, []).append(aid)

            for did, aid, pkg, ver, opened_day, fix_by in self.conn.execute(
                "SELECT deployment_id, advisory_id, package, version, opened_day, fix_by FROM exposures"
            ):
                exp = {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "package": pkg,
                    "version": ver,
                    "opened_day": opened_day,
                    "fix_by": fix_by,
                }
                self.exposures[(did, aid)] = exp
                self.exposures_by_dep_pkg.setdefault((did, pkg), {})[aid] = exp

            for day, slots, ups_json in self.conn.execute("SELECT day, slots, upgrades_json FROM plans"):
                self.plans[day] = {
                    "day": day,
                    "slots": slots,
                    "upgrades": json.loads(ups_json),
                }

            for caller, idem_key, method, path, body_canonical, status, response_body in self.conn.execute(
                "SELECT caller, idem_key, method, path, body_canonical, status, response_body FROM idempotency_records"
            ):
                self.idempotency[(caller, idem_key)] = {
                    "method": method,
                    "path": path,
                    "body_canonical": body_canonical,
                    "status": status,
                    "response_body": response_body,
                }

    def _wipe_db_tables(self) -> None:
        for tbl in (
            "meta",
            "tokens",
            "used_tokens",
            "teams",
            "deployments",
            "deployment_packages",
            "releases",
            "advisories",
            "exposures",
            "plans",
            "idempotency_records",
        ):
            self.conn.execute(f"DELETE FROM {tbl}")

    @staticmethod
    def _caller_role(caller: str) -> str:
        if caller.startswith("team:"):
            return "team"
        return caller

    @staticmethod
    def _caller_team_id(caller: str) -> Optional[str]:
        if caller.startswith("team:"):
            return caller[5:]
        return None

    def authenticate(self, token: str) -> str:
        with self.lock:
            caller = self.token_to_caller.get(token)
            if caller is None:
                raise DomainError(401, "unauthenticated", "Missing or invalid bearer token")
            return caller

    def check_deployment_access(self, caller: str, deployment_id: str) -> dict[str, Any]:
        with self.lock:
            dep = self.deployments.get(deployment_id)
            if dep is None:
                raise DomainError(404, "not_found", f"Unknown deployment: {deployment_id}")
            if caller.startswith("team:") and dep["team_id"] != caller[5:]:
                raise DomainError(404, "not_found", f"Unknown deployment: {deployment_id}")
            return dep

    def check_advisory_exists(self, advisory_id: str) -> None:
        with self.lock:
            if advisory_id not in self.advisories:
                raise DomainError(404, "not_found", f"Unknown advisory: {advisory_id}")

    def _format_deployment(self, dep: dict[str, Any]) -> dict[str, Any]:
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": [{"package": p, "version": dep["packages"][p]} for p in sorted(dep["packages"])],
            "last_scan_day": dep["last_scan_day"],
        }

    def _format_advisory(self, adv: dict[str, Any]) -> dict[str, Any]:
        return {
            "advisory_id": adv["advisory_id"],
            "package": adv["package"],
            "ranges": [dict(r) for r in adv["ranges"]],
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"],
        }

    def _save_idempotency_tx(
        self,
        caller: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        status: int,
        response_body: str,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO idempotency_records (caller, idem_key, method, path, body_canonical, status, response_body)
            VALUES (?, ?, 'POST', ?, ?, ?, ?)
            """,
            (caller, idem_key, path, body_canonical, status, response_body),
        )

    def _record_idempotency_memory(
        self,
        caller: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        status: int,
        response_body: str,
    ) -> None:
        self.idempotency[(caller, idem_key)] = {
            "method": "POST",
            "path": path,
            "body_canonical": body_canonical,
            "status": status,
            "response_body": response_body,
        }

    def _check_idempotency_locked(
        self,
        caller: str,
        idem_key: str,
        path: str,
        body_canonical: str,
    ) -> Optional[tuple[int, str]]:
        existing = self.idempotency.get((caller, idem_key))
        if existing is None:
            return None
        if existing["path"] != path or existing["body_canonical"] != body_canonical:
            raise DomainError(
                409,
                "idempotency_key_reuse",
                "Idempotency-Key reused with different path or request body",
            )
        return (existing["status"], existing["response_body"])

    def _execute_idempotent(
        self,
        caller: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        day: int,
        fn: Any,
    ) -> tuple[int, str]:
        with self.lock:
            replay = self._check_idempotency_locked(caller, idem_key, path, body_canonical)
            if replay is not None:
                return replay

            if day < self.highest_day:
                err = DomainError(
                    409,
                    "stale_time",
                    f"Request day {day} is older than highest accepted day {self.highest_day}",
                )
                resp_body = err.to_body()
                self.conn.execute("BEGIN IMMEDIATE")
                try:
                    self._save_idempotency_tx(caller, idem_key, path, body_canonical, err.status, resp_body)
                    self.conn.execute("COMMIT")
                except Exception:
                    self.conn.execute("ROLLBACK")
                    raise
                self._record_idempotency_memory(caller, idem_key, path, body_canonical, err.status, resp_body)
                return (err.status, resp_body)

            self.conn.execute("BEGIN IMMEDIATE")
            try:
                status, resp_dict, mem_commit = fn()
                resp_body = canonical_json(resp_dict)
                self._save_idempotency_tx(caller, idem_key, path, body_canonical, status, resp_body)
                if 200 <= status < 300:
                    new_highest = max(self.highest_day, day)
                    self.conn.execute(
                        "INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_day', ?)",
                        (str(new_highest),),
                    )
                self.conn.execute("COMMIT")
            except DomainError as derr:
                self.conn.execute("ROLLBACK")
                resp_body = derr.to_body()
                self.conn.execute("BEGIN IMMEDIATE")
                try:
                    self._save_idempotency_tx(caller, idem_key, path, body_canonical, derr.status, resp_body)
                    self.conn.execute("COMMIT")
                except Exception:
                    self.conn.execute("ROLLBACK")
                    raise
                self._record_idempotency_memory(caller, idem_key, path, body_canonical, derr.status, resp_body)
                return (derr.status, resp_body)
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

            if mem_commit is not None:
                mem_commit()
            if 200 <= status < 300:
                self.highest_day = max(self.highest_day, day)
            self._record_idempotency_memory(caller, idem_key, path, body_canonical, status, resp_body)
            return (status, resp_body)

    def reset(self, data: dict[str, Any]) -> None:
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self._wipe_db_tables()
                self.conn.execute("INSERT INTO meta (k, v) VALUES ('highest_day', '0')")

                tokens_rows = [
                    ("feed", data["feed_token"]),
                    ("scanner", data["scanner_token"]),
                    ("ops", data["ops_token"]),
                ]
                used_rows = [(data["feed_token"],), (data["scanner_token"],), (data["ops_token"],)]

                team_rows = []
                for t in data["teams"]:
                    tid = t["team_id"]
                    tok = t["token"]
                    team_rows.append((tid,))
                    tokens_rows.append((f"team:{tid}", tok))
                    used_rows.append((tok,))

                dep_rows = [
                    (d["deployment_id"], d["team_id"], d["criticality"], canonical_json(d["windows"]), None)
                    for d in data["deployments"]
                ]

                self.conn.executemany("INSERT INTO tokens (caller, token) VALUES (?, ?)", tokens_rows)
                self.conn.executemany("INSERT INTO used_tokens (token) VALUES (?)", used_rows)
                self.conn.executemany("INSERT INTO teams (team_id) VALUES (?)", team_rows)
                self.conn.executemany(
                    "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, last_scan_day) VALUES (?, ?, ?, ?, ?)",
                    dep_rows,
                )
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

            self._clear_memory()
            self.highest_day = 0
            for caller, tok in (("feed", data["feed_token"]), ("scanner", data["scanner_token"]), ("ops", data["ops_token"])):
                self.caller_to_token[caller] = tok
                self.token_to_caller[tok] = caller
                self.used_tokens.add(tok)
            for t in data["teams"]:
                tid = t["team_id"]
                tok = t["token"]
                self.teams.add(tid)
                caller = f"team:{tid}"
                self.caller_to_token[caller] = tok
                self.token_to_caller[tok] = caller
                self.used_tokens.add(tok)
            for d in data["deployments"]:
                wins = list(d["windows"])
                self.deployments[d["deployment_id"]] = {
                    "deployment_id": d["deployment_id"],
                    "team_id": d["team_id"],
                    "criticality": d["criticality"],
                    "windows": wins,
                    "windows_set": set(wins),
                    "packages": {},
                    "last_scan_day": None,
                }

    def export_state(self) -> dict[str, Any]:
        with self.lock:
            teams_out = [
                {"team_id": tid, "token": self.caller_to_token[f"team:{tid}"]}
                for tid in sorted(self.teams)
            ]
            deps_out = [
                self._format_deployment(self.deployments[did])
                for did in sorted(self.deployments)
            ]
            releases_out = [
                {"package": pkg, "version": ver, "day": self.releases[(pkg, ver)]}
                for pkg, ver in sorted(self.releases)
            ]
            advs_out = [
                self._format_advisory(self.advisories[aid])
                for aid in sorted(self.advisories)
            ]
            exps_out = [
                dict(self.exposures[k])
                for k in sorted(self.exposures)
            ]
            plans_out = [
                {
                    "day": d,
                    "slots": self.plans[d]["slots"],
                    "upgrades": [dict(u) for u in self.plans[d]["upgrades"]],
                }
                for d in sorted(self.plans)
            ]
            idem_out = [
                {
                    "caller": caller,
                    "key": key,
                    "method": rec["method"],
                    "path": rec["path"],
                    "body_canonical": rec["body_canonical"],
                    "status": rec["status"],
                    "response_body": rec["response_body"],
                }
                for (caller, key), rec in sorted(self.idempotency.items())
            ]
            return {
                "format": EXPORT_FORMAT,
                "highest_day": self.highest_day,
                "tokens": {
                    "feed_token": self.caller_to_token["feed"],
                    "scanner_token": self.caller_to_token["scanner"],
                    "ops_token": self.caller_to_token["ops"],
                    "used_tokens": sorted(self.used_tokens),
                },
                "teams": teams_out,
                "deployments": deps_out,
                "releases": releases_out,
                "advisories": advs_out,
                "exposures": exps_out,
                "plans": plans_out,
                "idempotency_records": idem_out,
            }

    def import_state(self, data: dict[str, Any]) -> None:
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self._wipe_db_tables()
                self.conn.execute(
                    "INSERT INTO meta (k, v) VALUES ('highest_day', ?)",
                    (str(data["highest_day"]),),
                )

                token_rows = [
                    ("feed", data["feed_token"]),
                    ("scanner", data["scanner_token"]),
                    ("ops", data["ops_token"]),
                ]
                team_rows = []
                for t in data["teams"]:
                    team_rows.append((t["team_id"],))
                    token_rows.append((f"team:{t['team_id']}", t["token"]))

                self.conn.executemany("INSERT INTO tokens (caller, token) VALUES (?, ?)", token_rows)
                self.conn.executemany("INSERT INTO used_tokens (token) VALUES (?)", [(u,) for u in data["used_tokens"]])
                self.conn.executemany("INSERT INTO teams (team_id) VALUES (?)", team_rows)

                dep_rows = []
                dep_pkg_rows = []
                for d in data["deployments"]:
                    dep_rows.append(
                        (
                            d["deployment_id"],
                            d["team_id"],
                            d["criticality"],
                            canonical_json(d["windows"]),
                            d["last_scan_day"],
                        )
                    )
                    for p in d["packages"]:
                        dep_pkg_rows.append((d["deployment_id"], p["package"], p["version"]))
                self.conn.executemany(
                    "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, last_scan_day) VALUES (?, ?, ?, ?, ?)",
                    dep_rows,
                )
                self.conn.executemany(
                    "INSERT INTO deployment_packages (deployment_id, package, version) VALUES (?, ?, ?)",
                    dep_pkg_rows,
                )

                self.conn.executemany(
                    "INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                    [(r["package"], r["version"], r["day"]) for r in data["releases"]],
                )

                self.conn.executemany(
                    "INSERT INTO advisories (advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            a["advisory_id"],
                            a["package"],
                            canonical_json(a["ranges"]),
                            a["severity"],
                            a["likelihood"],
                            a["published_day"],
                            a["exploited_day"],
                        )
                        for a in data["advisories"]
                    ],
                )

                self.conn.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, package, version, opened_day, fix_by) VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            e["deployment_id"],
                            e["advisory_id"],
                            e["package"],
                            e["version"],
                            e["opened_day"],
                            e["fix_by"],
                        )
                        for e in data["exposures"]
                    ],
                )

                self.conn.executemany(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    [(p["day"], p["slots"], canonical_json(p["upgrades"])) for p in data["plans"]],
                )

                self.conn.executemany(
                    "INSERT INTO idempotency_records (caller, idem_key, method, path, body_canonical, status, response_body) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            r["caller"],
                            r["key"],
                            r["method"],
                            r["path"],
                            r["body_canonical"],
                            r["status"],
                            r["response_body"],
                        )
                        for r in data["idempotency_records"]
                    ],
                )
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

            self._load_from_db()

    def issue_token(
        self,
        caller: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        data: dict[str, Any],
    ) -> tuple[int, str]:
        day = data["day"]
        new_token = data["token"]
        team_id = data["team_id"]
        role = data["role"]

        def op() -> tuple[int, dict[str, Any], Any]:
            if team_id is not None:
                if team_id not in self.teams:
                    raise DomainError(404, "not_found", f"Unknown team: {team_id}")
                target_caller = f"team:{team_id}"
                resp = {"token": {"team_id": team_id, "day": day}}
            else:
                target_caller = role
                resp = {"token": {"role": role, "day": day}}

            if new_token in self.used_tokens:
                raise DomainError(409, "token_taken", "Token is currently held or was previously held")

            old_token = self.caller_to_token.get(target_caller)
            self.conn.execute(
                "INSERT OR REPLACE INTO tokens (caller, token) VALUES (?, ?)",
                (target_caller, new_token),
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO used_tokens (token) VALUES (?)",
                (new_token,),
            )

            def commit_mem() -> None:
                if old_token is not None:
                    self.token_to_caller.pop(old_token, None)
                self.caller_to_token[target_caller] = new_token
                self.token_to_caller[new_token] = target_caller
                self.used_tokens.add(new_token)

            return (200, resp, commit_mem)

        return self._execute_idempotent(caller, idem_key, path, body_canonical, day, op)

    def publish_release(
        self,
        caller: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        data: dict[str, Any],
    ) -> tuple[int, str]:
        pkg = data["package"]
        ver = data["version"]
        day = data["day"]

        def op() -> tuple[int, dict[str, Any], Any]:
            if (pkg, ver) in self.releases:
                raise DomainError(409, "already_released", f"Release {pkg} {ver} already exists")

            self.conn.execute(
                "INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                (pkg, ver, day),
            )
            ver_tuple = parse_version(ver)

            def commit_mem() -> None:
                self.releases[(pkg, ver)] = day
                lst = self.releases_by_pkg.setdefault(pkg, [])
                lst.append((ver_tuple, ver))
                lst.sort(key=lambda x: x[0])

            resp = {"release": {"package": pkg, "version": ver, "day": day}}
            return (201, resp, commit_mem)

        return self._execute_idempotent(caller, idem_key, path, body_canonical, day, op)

    def publish_advisory(
        self,
        caller: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        data: dict[str, Any],
    ) -> tuple[int, str]:
        aid = data["advisory_id"]
        pkg = data["package"]
        ranges = data["ranges"]
        sev = data["severity"]
        lik = data["likelihood"]
        day = data["day"]

        def op() -> tuple[int, dict[str, Any], Any]:
            if aid in self.advisories:
                raise DomainError(409, "already_exists", f"Advisory {aid} already exists")

            compiled = [
                {
                    "introduced": r["introduced"],
                    "fixed": r["fixed"],
                    "introduced_tuple": parse_version(r["introduced"]) if r["introduced"] is not None else None,
                    "fixed_tuple": parse_version(r["fixed"]) if r["fixed"] is not None else None,
                }
                for r in ranges
            ]
            self.conn.execute(
                """
                INSERT INTO advisories (advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day)
                VALUES (?, ?, ?, ?, ?, ?, NULL)
                """,
                (aid, pkg, canonical_json(ranges), sev, lik, day),
            )

            opened_fix_by = day + fix_window(sev)
            new_exps: list[dict[str, Any]] = []
            for did, dep in self.deployments.items():
                ver = dep["packages"].get(pkg)
                if ver is not None and version_in_ranges(parse_version(ver), compiled):
                    exp = {
                        "deployment_id": did,
                        "advisory_id": aid,
                        "package": pkg,
                        "version": ver,
                        "opened_day": day,
                        "fix_by": opened_fix_by,
                    }
                    new_exps.append(exp)

            if new_exps:
                self.conn.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, package, version, opened_day, fix_by) VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (e["deployment_id"], e["advisory_id"], e["package"], e["version"], e["opened_day"], e["fix_by"])
                        for e in new_exps
                    ],
                )

            adv_rec = {
                "advisory_id": aid,
                "package": pkg,
                "ranges": [dict(r) for r in ranges],
                "compiled_ranges": compiled,
                "severity": sev,
                "likelihood": lik,
                "published_day": day,
                "exploited_day": None,
            }

            def commit_mem() -> None:
                self.advisories[aid] = adv_rec
                self.advisories_by_pkg.setdefault(pkg, []).append(aid)
                for e in new_exps:
                    self.exposures[(e["deployment_id"], aid)] = e
                    self.exposures_by_dep_pkg.setdefault((e["deployment_id"], pkg), {})[aid] = e

            resp = {"advisory": self._format_advisory(adv_rec)}
            return (201, resp, commit_mem)

        return self._execute_idempotent(caller, idem_key, path, body_canonical, day, op)

    def flag_exploited(
        self,
        caller: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        advisory_id: str,
        data: dict[str, Any],
    ) -> tuple[int, str]:
        day = data["day"]

        def op() -> tuple[int, dict[str, Any], Any]:
            adv = self.advisories.get(advisory_id)
            if adv is None:
                raise DomainError(404, "not_found", f"Unknown advisory: {advisory_id}")
            if adv["exploited_day"] is not None:
                raise DomainError(409, "already_exploited", f"Advisory {advisory_id} is already flagged exploited")

            self.conn.execute(
                "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                (day, advisory_id),
            )

            updated = dict(adv)
            updated["exploited_day"] = day

            def commit_mem() -> None:
                adv["exploited_day"] = day

            return (200, {"advisory": self._format_advisory(updated)}, commit_mem)

        return self._execute_idempotent(caller, idem_key, path, body_canonical, day, op)

    def record_scan(
        self,
        caller: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        deployment_id: str,
        data: dict[str, Any],
    ) -> tuple[int, str]:
        day = data["day"]
        packages_list = data["packages"]

        def op() -> tuple[int, dict[str, Any], Any]:
            dep = self.deployments.get(deployment_id)
            if dep is None:
                raise DomainError(404, "not_found", f"Unknown deployment: {deployment_id}")

            new_pkgs: dict[str, str] = {}
            new_pkg_tuples: dict[str, tuple[int, int, int]] = {}
            for item in packages_list:
                pkg = item["package"]
                ver = item["version"]
                if (pkg, ver) not in self.releases:
                    raise DomainError(409, "unknown_release", f"Unknown release: {pkg} {ver}")
                new_pkgs[pkg] = ver
                new_pkg_tuples[pkg] = parse_version(ver)

            # Determine exposure closures, updates, and openings
            to_delete: list[tuple[str, str]] = []
            to_update_ver: list[tuple[str, str, str, str]] = []  # (ver, did, aid, pkg)
            to_insert: list[dict[str, Any]] = []

            existing_for_dep = [
                exp for (did, _), exp in self.exposures.items() if did == deployment_id
            ]
            still_open_aids: set[str] = set()
            for exp in existing_for_dep:
                aid = exp["advisory_id"]
                pkg = exp["package"]
                adv = self.advisories[aid]
                new_ver = new_pkgs.get(pkg)
                if new_ver is not None and version_in_ranges(new_pkg_tuples[pkg], adv["compiled_ranges"]):
                    still_open_aids.add(aid)
                    if new_ver != exp["version"]:
                        to_update_ver.append((new_ver, deployment_id, aid, pkg))
                else:
                    to_delete.append((deployment_id, aid))

            for pkg, ver_tuple in new_pkg_tuples.items():
                ver = new_pkgs[pkg]
                for aid in self.advisories_by_pkg.get(pkg, ()):
                    if aid in still_open_aids:
                        continue
                    adv = self.advisories[aid]
                    if version_in_ranges(ver_tuple, adv["compiled_ranges"]):
                        to_insert.append(
                            {
                                "deployment_id": deployment_id,
                                "advisory_id": aid,
                                "package": pkg,
                                "version": ver,
                                "opened_day": day,
                                "fix_by": day + fix_window(adv["severity"]),
                            }
                        )

            self.conn.execute(
                "UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?",
                (day, deployment_id),
            )
            self.conn.execute(
                "DELETE FROM deployment_packages WHERE deployment_id = ?",
                (deployment_id,),
            )
            if new_pkgs:
                self.conn.executemany(
                    "INSERT INTO deployment_packages (deployment_id, package, version) VALUES (?, ?, ?)",
                    [(deployment_id, pkg, ver) for pkg, ver in new_pkgs.items()],
                )
            if to_delete:
                self.conn.executemany(
                    "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                    to_delete,
                )
            for new_ver, did, aid, _ in to_update_ver:
                self.conn.execute(
                    "UPDATE exposures SET version = ? WHERE deployment_id = ? AND advisory_id = ?",
                    (new_ver, did, aid),
                )
            if to_insert:
                self.conn.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, package, version, opened_day, fix_by) VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (e["deployment_id"], e["advisory_id"], e["package"], e["version"], e["opened_day"], e["fix_by"])
                        for e in to_insert
                    ],
                )

            def commit_mem() -> None:
                dep["packages"] = new_pkgs
                dep["last_scan_day"] = day
                for did, aid in to_delete:
                    old_exp = self.exposures.pop((did, aid), None)
                    if old_exp is not None:
                        pkg_map = self.exposures_by_dep_pkg.get((did, old_exp["package"]))
                        if pkg_map is not None:
                            pkg_map.pop(aid, None)
                            if not pkg_map:
                                self.exposures_by_dep_pkg.pop((did, old_exp["package"]), None)
                for new_ver, did, aid, _ in to_update_ver:
                    self.exposures[(did, aid)]["version"] = new_ver
                for e in to_insert:
                    self.exposures[(e["deployment_id"], e["advisory_id"])] = e
                    self.exposures_by_dep_pkg.setdefault((e["deployment_id"], e["package"]), {})[
                        e["advisory_id"]
                    ] = e

            dep_snapshot = {
                "deployment_id": deployment_id,
                "team_id": dep["team_id"],
                "criticality": dep["criticality"],
                "windows": list(dep["windows"]),
                "packages": [{"package": p, "version": new_pkgs[p]} for p in sorted(new_pkgs)],
                "last_scan_day": day,
            }
            return (200, {"deployment": dep_snapshot}, commit_mem)

        return self._execute_idempotent(caller, idem_key, path, body_canonical, day, op)

    def change_deployment(
        self,
        caller: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        deployment_id: str,
        data: dict[str, Any],
    ) -> tuple[int, str]:
        day = data["day"]
        new_crit = data["criticality"]
        new_wins = data["windows"]

        def op() -> tuple[int, dict[str, Any], Any]:
            dep = self.deployments.get(deployment_id)
            if dep is None:
                raise DomainError(404, "not_found", f"Unknown deployment: {deployment_id}")

            crit = new_crit if new_crit is not None else dep["criticality"]
            wins = list(new_wins) if new_wins is not None else list(dep["windows"])

            self.conn.execute(
                "UPDATE deployments SET criticality = ?, windows_json = ? WHERE deployment_id = ?",
                (crit, canonical_json(wins), deployment_id),
            )

            def commit_mem() -> None:
                dep["criticality"] = crit
                dep["windows"] = wins
                dep["windows_set"] = set(wins)

            dep_snapshot = {
                "deployment_id": deployment_id,
                "team_id": dep["team_id"],
                "criticality": crit,
                "windows": wins,
                "packages": [{"package": p, "version": dep["packages"][p]} for p in sorted(dep["packages"])],
                "last_scan_day": dep["last_scan_day"],
            }
            return (200, {"deployment": dep_snapshot}, commit_mem)

        return self._execute_idempotent(caller, idem_key, path, body_canonical, day, op)

    def create_plan(
        self,
        caller: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        data: dict[str, Any],
    ) -> tuple[int, str]:
        day = data["day"]
        slots = data["slots"]

        def op() -> tuple[int, dict[str, Any], Any]:
            if day in self.plans:
                raise DomainError(409, "already_planned", f"A plan already exists for day {day}")

            upgrades: list[dict[str, str]] = []
            if slots > 0:
                weekday = day % 7
                candidates: list[tuple[int, int, int, int, str, str, str]] = []
                # Candidate tuple for sorting:
                # (-closed_window_weight, -closed_today_weight, -closed_count, -closed_likelihood, dep_id, pkg, target_ver)

                # Cache compiled version-closure check per (pkg, aid, target_ver_str) if repeated across deployments
                close_cache: dict[tuple[str, str], bool] = {}

                for did, dep in self.deployments.items():
                    if weekday not in dep["windows_set"]:
                        continue
                    wins_set = dep["windows_set"]
                    gap = 1
                    while gap <= 7 and ((day + gap) % 7) not in wins_set:
                        gap += 1
                    crit = dep["criticality"]

                    for pkg, cur_ver_str in dep["packages"].items():
                        open_exps_map = self.exposures_by_dep_pkg.get((did, pkg))
                        if not open_exps_map:
                            continue
                        pkg_releases = self.releases_by_pkg.get(pkg)
                        if not pkg_releases:
                            continue
                        cur_ver_tuple = parse_version(cur_ver_str)

                        # Precompute exposure metrics for this (did, pkg)
                        exp_metrics: list[tuple[str, list[dict[str, Any]], int, int, int]] = []
                        for aid, exp in open_exps_map.items():
                            adv = self.advisories[aid]
                            mult_exp = (
                                10
                                if (adv["exploited_day"] is not None and adv["exploited_day"] <= day)
                                else 1
                            )
                            base = crit * adv["severity"] * mult_exp
                            fix_by = exp["fix_by"]
                            w_today = base * (5 if day > fix_by else 1)
                            normal_days = max(0, min(day + gap - 1, fix_by) - day + 1)
                            overdue_days = gap - normal_days
                            w_window = base * (normal_days + 5 * overdue_days)
                            exp_metrics.append((aid, adv["compiled_ranges"], w_window, w_today, adv["likelihood"]))

                        best_choice: Optional[tuple[int, int, int, int, tuple[int, int, int], str]] = None
                        for rel_tuple, rel_str in pkg_releases:
                            if rel_tuple <= cur_ver_tuple:
                                continue
                            c_win = 0
                            c_today = 0
                            c_cnt = 0
                            c_lik = 0
                            for aid, compiled_ranges, w_window, w_today, lik in exp_metrics:
                                cache_key = (aid, rel_str)
                                closes = close_cache.get(cache_key)
                                if closes is None:
                                    closes = not version_in_ranges(rel_tuple, compiled_ranges)
                                    close_cache[cache_key] = closes
                                if closes:
                                    c_win += w_window
                                    c_today += w_today
                                    c_cnt += 1
                                    c_lik += lik
                            if c_cnt == 0:
                                continue
                            score_key = (-c_win, -c_today, -c_cnt, -c_lik, rel_tuple, rel_str)
                            if best_choice is None or score_key < best_choice:
                                best_choice = score_key

                        if best_choice is not None:
                            neg_win, neg_today, neg_cnt, neg_lik, _, best_ver_str = best_choice
                            candidates.append(
                                (neg_win, neg_today, neg_cnt, neg_lik, did, pkg, best_ver_str)
                            )

                candidates.sort()
                for _, _, _, _, did, pkg, ver_str in candidates[:slots]:
                    upgrades.append({"deployment_id": did, "package": pkg, "version": ver_str})

            self.conn.execute(
                "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                (day, slots, canonical_json(upgrades)),
            )

            plan_rec = {"day": day, "slots": slots, "upgrades": upgrades}

            def commit_mem() -> None:
                self.plans[day] = plan_rec

            return (201, {"plan": plan_rec}, commit_mem)

        return self._execute_idempotent(caller, idem_key, path, body_canonical, day, op)

    def get_advisory(self, advisory_id: str) -> dict[str, Any]:
        with self.lock:
            adv = self.advisories.get(advisory_id)
            if adv is None:
                raise DomainError(404, "not_found", f"Unknown advisory: {advisory_id}")
            return {"advisory": self._format_advisory(adv)}

    def get_deployment(self, caller: str, deployment_id: str) -> dict[str, Any]:
        with self.lock:
            dep = self.check_deployment_access(caller, deployment_id)
            return {"deployment": self._format_deployment(dep)}

    def list_exposures(
        self,
        caller: str,
        deployment_id: Optional[str],
        limit: int,
        after: Optional[tuple[str, str]],
    ) -> dict[str, Any]:
        with self.lock:
            team_filter = self._caller_team_id(caller)
            if deployment_id is not None:
                dep = self.deployments.get(deployment_id)
                if dep is None or (team_filter is not None and dep["team_id"] != team_filter):
                    raise DomainError(404, "not_found", f"Unknown deployment: {deployment_id}")

            matched_keys: list[tuple[str, str]] = []
            for key in sorted(self.exposures):
                did, _ = key
                if deployment_id is not None and did != deployment_id:
                    continue
                if team_filter is not None and self.deployments[did]["team_id"] != team_filter:
                    continue
                if after is not None and key <= after:
                    continue
                matched_keys.append(key)
                if len(matched_keys) > limit:
                    break

            has_more = len(matched_keys) > limit
            page_keys = matched_keys[:limit]
            day = self.highest_day
            items = []
            for key in page_keys:
                exp = self.exposures[key]
                adv = self.advisories[exp["advisory_id"]]
                items.append(
                    {
                        "deployment_id": exp["deployment_id"],
                        "advisory_id": exp["advisory_id"],
                        "package": exp["package"],
                        "version": exp["version"],
                        "opened_day": exp["opened_day"],
                        "fix_by": exp["fix_by"],
                        "exploited": adv["exploited_day"] is not None,
                        "overdue": day > exp["fix_by"],
                    }
                )
            return {"exposures": items, "has_more": has_more}

    def get_summary(self) -> dict[str, Any]:
        with self.lock:
            day = self.highest_day
            open_count = len(self.exposures)
            overdue_count = 0
            exploited_count = 0
            risk = 0
            for exp in self.exposures.values():
                dep = self.deployments[exp["deployment_id"]]
                adv = self.advisories[exp["advisory_id"]]
                is_overdue = day > exp["fix_by"]
                is_exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= day
                if is_overdue:
                    overdue_count += 1
                if adv["exploited_day"] is not None:
                    exploited_count += 1
                weight = (
                    dep["criticality"]
                    * adv["severity"]
                    * (10 if is_exploited else 1)
                    * (5 if is_overdue else 1)
                )
                risk += weight
            return {
                "day": day,
                "open_exposures": open_count,
                "overdue": overdue_count,
                "exploited_open": exploited_count,
                "risk": risk,
            }
