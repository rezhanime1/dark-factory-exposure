import json
import re
from typing import Any, Optional

PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}\Z")
VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")

EXPORT_FORMAT = "exposure-stage1-export-v1"


class ValidationError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def _reject_constant(val: str) -> None:
    raise ValidationError(f"Invalid JSON constant: {val}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValidationError(f"Duplicate JSON key: {k}")
        obj[k] = v
    return obj


def parse_json_object(raw_bytes: bytes) -> dict[str, Any]:
    if not raw_bytes:
        raise ValidationError("Empty request body")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("Request body is not valid UTF-8") from exc
    try:
        data = json.loads(
            text,
            parse_constant=_reject_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except ValidationError:
        raise
    except Exception as exc:
        raise ValidationError("Malformed JSON body") from exc
    if type(data) is not dict:
        raise ValidationError("JSON body must be an object")
    return data


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def require_exact_keys(obj: dict[str, Any], expected: set[str], ctx: str = "body") -> None:
    if type(obj) is not dict:
        raise ValidationError(f"{ctx} must be an object")
    keys = set(obj.keys())
    extra = keys - expected
    if extra:
        raise ValidationError(f"Unexpected field(s) in {ctx}: {', '.join(sorted(extra))}")
    missing = expected - keys
    if missing:
        raise ValidationError(f"Missing field(s) in {ctx}: {', '.join(sorted(missing))}")


def require_allowed_keys(obj: dict[str, Any], allowed: set[str], ctx: str = "body") -> None:
    if type(obj) is not dict:
        raise ValidationError(f"{ctx} must be an object")
    extra = set(obj.keys()) - allowed
    if extra:
        raise ValidationError(f"Unexpected field(s) in {ctx}: {', '.join(sorted(extra))}")


def require_int(val: Any, field: str, min_val: Optional[int] = None, max_val: Optional[int] = None) -> int:
    if type(val) is not int:
        raise ValidationError(f"{field} must be an integer")
    if min_val is not None and val < min_val:
        raise ValidationError(f"{field} must be >= {min_val}")
    if max_val is not None and val > max_val:
        raise ValidationError(f"{field} must be <= {max_val}")
    return val


def require_bool(val: Any, field: str) -> bool:
    if type(val) is not bool:
        raise ValidationError(f"{field} must be a boolean")
    return val


def require_nonempty_str(val: Any, field: str) -> str:
    if type(val) is not str or len(val) == 0:
        raise ValidationError(f"{field} must be a non-empty string")
    return val


def require_id(val: Any, field: str) -> str:
    if type(val) is not str or not ID_RE.match(val):
        raise ValidationError(f"{field} must be a valid identifier")
    return val


def require_package(val: Any, field: str = "package") -> str:
    if type(val) is not str or not PACKAGE_RE.match(val):
        raise ValidationError(f"{field} must be a valid package name")
    return val


def parse_version(val: Any, field: str = "version") -> tuple[int, int, int]:
    if type(val) is not str:
        raise ValidationError(f"{field} must be a version string")
    m = VERSION_RE.match(val)
    if not m:
        raise ValidationError(f"{field} must be MAJOR.MINOR.PATCH")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def require_windows(val: Any, field: str = "windows") -> list[int]:
    if type(val) is not list or len(val) == 0:
        raise ValidationError(f"{field} must be a non-empty list")
    seen: set[int] = set()
    result: list[int] = []
    for item in val:
        w = require_int(item, f"{field}[]", 0, 6)
        if w in seen:
            raise ValidationError(f"{field} must contain distinct integers")
        seen.add(w)
        result.append(w)
    return sorted(result)


def validate_range(val: Any, ctx: str = "range") -> dict[str, Optional[str]]:
    if type(val) is not dict:
        raise ValidationError(f"{ctx} must be an object")
    require_exact_keys(val, {"introduced", "fixed"}, ctx)
    intro = val["introduced"]
    fixed = val["fixed"]
    intro_ver: Optional[tuple[int, int, int]] = None
    fixed_ver: Optional[tuple[int, int, int]] = None
    if intro is not None:
        intro_ver = parse_version(intro, f"{ctx}.introduced")
    if fixed is not None:
        fixed_ver = parse_version(fixed, f"{ctx}.fixed")
    if intro_ver is not None and fixed_ver is not None and intro_ver >= fixed_ver:
        raise ValidationError(f"{ctx}.introduced must be older than {ctx}.fixed")
    return {"introduced": intro, "fixed": fixed}


def version_in_range(ver: tuple[int, int, int], rng: dict[str, Any]) -> bool:
    intro = rng["introduced_tuple"]
    fixed = rng["fixed_tuple"]
    if intro is not None and ver < intro:
        return False
    if fixed is not None and ver >= fixed:
        return False
    return True


def version_in_ranges(ver: tuple[int, int, int], ranges: list[dict[str, Any]]) -> bool:
    for rng in ranges:
        if version_in_range(ver, rng):
            return True
    return False


def validate_reset_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(
        body,
        {"teams", "deployments", "feed_token", "scanner_token", "ops_token"},
        "reset body",
    )
    feed_token = require_nonempty_str(body["feed_token"], "feed_token")
    scanner_token = require_nonempty_str(body["scanner_token"], "scanner_token")
    ops_token = require_nonempty_str(body["ops_token"], "ops_token")

    tokens_seen: set[str] = {feed_token, scanner_token, ops_token}
    if len(tokens_seen) != 3:
        raise ValidationError("Caller tokens must be unique")

    raw_teams = body["teams"]
    if type(raw_teams) is not list:
        raise ValidationError("teams must be a list")
    teams: list[dict[str, str]] = []
    team_ids: set[str] = set()
    for i, item in enumerate(raw_teams):
        if type(item) is not dict:
            raise ValidationError(f"teams[{i}] must be an object")
        require_exact_keys(item, {"team_id", "token"}, f"teams[{i}]")
        tid = require_id(item["team_id"], f"teams[{i}].team_id")
        tok = require_nonempty_str(item["token"], f"teams[{i}].token")
        if tid in team_ids:
            raise ValidationError(f"Duplicate team_id: {tid}")
        if tok in tokens_seen:
            raise ValidationError("All tokens must be unique")
        team_ids.add(tid)
        tokens_seen.add(tok)
        teams.append({"team_id": tid, "token": tok})

    raw_deps = body["deployments"]
    if type(raw_deps) is not list:
        raise ValidationError("deployments must be a list")
    deployments: list[dict[str, Any]] = []
    dep_ids: set[str] = set()
    for i, item in enumerate(raw_deps):
        if type(item) is not dict:
            raise ValidationError(f"deployments[{i}] must be an object")
        require_exact_keys(
            item,
            {"deployment_id", "team_id", "criticality", "windows"},
            f"deployments[{i}]",
        )
        did = require_id(item["deployment_id"], f"deployments[{i}].deployment_id")
        tid = require_id(item["team_id"], f"deployments[{i}].team_id")
        if did in dep_ids:
            raise ValidationError(f"Duplicate deployment_id: {did}")
        if tid not in team_ids:
            raise ValidationError(f"deployments[{i}].team_id references unknown team: {tid}")
        crit = require_int(item["criticality"], f"deployments[{i}].criticality", 1, 5)
        wins = require_windows(item["windows"], f"deployments[{i}].windows")
        dep_ids.add(did)
        deployments.append(
            {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": wins,
            }
        )

    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }


def validate_token_body(body: dict[str, Any]) -> dict[str, Any]:
    keys = set(body.keys())
    if keys == {"day", "token", "team_id"}:
        day = require_int(body["day"], "day", 0)
        token = require_nonempty_str(body["token"], "token")
        team_id = require_id(body["team_id"], "team_id")
        return {"day": day, "token": token, "team_id": team_id, "role": None}
    if keys == {"day", "token", "role"}:
        day = require_int(body["day"], "day", 0)
        token = require_nonempty_str(body["token"], "token")
        role = body["role"]
        if role not in ("feed", "scanner"):
            raise ValidationError("role must be 'feed' or 'scanner'")
        return {"day": day, "token": token, "team_id": None, "role": role}
    raise ValidationError("Invalid fields for POST /tokens")


def validate_release_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"package", "version", "day"}, "release body")
    pkg = require_package(body["package"], "package")
    ver_str = body["version"]
    parse_version(ver_str, "version")
    day = require_int(body["day"], "day", 0)
    return {"package": pkg, "version": ver_str, "day": day}


def validate_advisory_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(
        body,
        {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
        "advisory body",
    )
    adv_id = require_id(body["advisory_id"], "advisory_id")
    pkg = require_package(body["package"], "package")
    raw_ranges = body["ranges"]
    if type(raw_ranges) is not list or not (1 <= len(raw_ranges) <= 10):
        raise ValidationError("ranges must be a list of 1 to 10 range objects")
    ranges = [validate_range(r, f"ranges[{i}]") for i, r in enumerate(raw_ranges)]
    severity = require_int(body["severity"], "severity", 0, 100)
    likelihood = require_int(body["likelihood"], "likelihood", 0, 1000)
    day = require_int(body["day"], "day", 0)
    return {
        "advisory_id": adv_id,
        "package": pkg,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    }


def validate_exploited_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day"}, "exploited body")
    day = require_int(body["day"], "day", 0)
    return {"day": day}


def validate_scan_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day", "packages"}, "scan body")
    day = require_int(body["day"], "day", 0)
    raw_pkgs = body["packages"]
    if type(raw_pkgs) is not list:
        raise ValidationError("packages must be a list")
    seen_pkgs: set[str] = set()
    packages: list[dict[str, str]] = []
    for i, item in enumerate(raw_pkgs):
        if type(item) is not dict:
            raise ValidationError(f"packages[{i}] must be an object")
        require_exact_keys(item, {"package", "version"}, f"packages[{i}]")
        pkg = require_package(item["package"], f"packages[{i}].package")
        ver = item["version"]
        parse_version(ver, f"packages[{i}].version")
        if pkg in seen_pkgs:
            raise ValidationError(f"Duplicate package in scan: {pkg}")
        seen_pkgs.add(pkg)
        packages.append({"package": pkg, "version": ver})
    return {"day": day, "packages": packages}


def validate_change_body(body: dict[str, Any]) -> dict[str, Any]:
    require_allowed_keys(body, {"day", "criticality", "windows"}, "change body")
    if "day" not in body:
        raise ValidationError("Missing field: day")
    if "criticality" not in body and "windows" not in body:
        raise ValidationError("Change must specify at least one of criticality or windows")
    day = require_int(body["day"], "day", 0)
    crit = None
    wins = None
    if "criticality" in body:
        crit = require_int(body["criticality"], "criticality", 1, 5)
    if "windows" in body:
        wins = require_windows(body["windows"], "windows")
    return {"day": day, "criticality": crit, "windows": wins}


def validate_plan_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day", "slots"}, "plan body")
    day = require_int(body["day"], "day", 0)
    slots = require_int(body["slots"], "slots", 0, 1000)
    return {"day": day, "slots": slots}


def fix_window(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def validate_export_document(doc: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(
        doc,
        {
            "format",
            "highest_day",
            "tokens",
            "teams",
            "deployments",
            "releases",
            "advisories",
            "exposures",
            "plans",
            "idempotency_records",
        },
        "export document",
    )
    if doc["format"] != EXPORT_FORMAT:
        raise ValidationError("Unsupported or unrecognized export format")
    highest_day = require_int(doc["highest_day"], "highest_day", 0)

    # Tokens
    tok_obj = doc["tokens"]
    if type(tok_obj) is not dict:
        raise ValidationError("tokens must be an object")
    require_exact_keys(
        tok_obj,
        {"feed_token", "scanner_token", "ops_token", "used_tokens"},
        "tokens",
    )
    feed_token = require_nonempty_str(tok_obj["feed_token"], "tokens.feed_token")
    scanner_token = require_nonempty_str(tok_obj["scanner_token"], "tokens.scanner_token")
    ops_token = require_nonempty_str(tok_obj["ops_token"], "tokens.ops_token")
    raw_used = tok_obj["used_tokens"]
    if type(raw_used) is not list:
        raise ValidationError("tokens.used_tokens must be a list")
    used_tokens: set[str] = set()
    for i, t in enumerate(raw_used):
        ts = require_nonempty_str(t, f"tokens.used_tokens[{i}]")
        if ts in used_tokens:
            raise ValidationError("Duplicate entry in tokens.used_tokens")
        used_tokens.add(ts)

    active_tokens: set[str] = {feed_token, scanner_token, ops_token}
    if len(active_tokens) != 3:
        raise ValidationError("Active caller tokens must be unique")

    # Teams
    raw_teams = doc["teams"]
    if type(raw_teams) is not list:
        raise ValidationError("teams must be a list")
    teams: list[dict[str, str]] = []
    team_ids: set[str] = set()
    for i, t in enumerate(raw_teams):
        if type(t) is not dict:
            raise ValidationError(f"teams[{i}] must be an object")
        require_exact_keys(t, {"team_id", "token"}, f"teams[{i}]")
        tid = require_id(t["team_id"], f"teams[{i}].team_id")
        tok = require_nonempty_str(t["token"], f"teams[{i}].token")
        if tid in team_ids:
            raise ValidationError(f"Duplicate team_id: {tid}")
        if tok in active_tokens:
            raise ValidationError("Active tokens must be unique")
        team_ids.add(tid)
        active_tokens.add(tok)
        teams.append({"team_id": tid, "token": tok})

    if not active_tokens.issubset(used_tokens):
        raise ValidationError("All active tokens must appear in tokens.used_tokens")

    # Releases
    raw_releases = doc["releases"]
    if type(raw_releases) is not list:
        raise ValidationError("releases must be a list")
    releases: list[dict[str, Any]] = []
    release_keys: set[tuple[str, str]] = set()
    for i, r in enumerate(raw_releases):
        if type(r) is not dict:
            raise ValidationError(f"releases[{i}] must be an object")
        require_exact_keys(r, {"package", "version", "day"}, f"releases[{i}]")
        pkg = require_package(r["package"], f"releases[{i}].package")
        ver = r["version"]
        parse_version(ver, f"releases[{i}].version")
        rday = require_int(r["day"], f"releases[{i}].day", 0, highest_day)
        if (pkg, ver) in release_keys:
            raise ValidationError(f"Duplicate release: {pkg} {ver}")
        release_keys.add((pkg, ver))
        releases.append({"package": pkg, "version": ver, "day": rday})

    # Deployments
    raw_deps = doc["deployments"]
    if type(raw_deps) is not list:
        raise ValidationError("deployments must be a list")
    deployments: list[dict[str, Any]] = []
    dep_map: dict[str, dict[str, str]] = {}
    for i, d in enumerate(raw_deps):
        if type(d) is not dict:
            raise ValidationError(f"deployments[{i}] must be an object")
        require_exact_keys(
            d,
            {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
            f"deployments[{i}]",
        )
        did = require_id(d["deployment_id"], f"deployments[{i}].deployment_id")
        tid = require_id(d["team_id"], f"deployments[{i}].team_id")
        if did in dep_map:
            raise ValidationError(f"Duplicate deployment_id: {did}")
        if tid not in team_ids:
            raise ValidationError(f"deployments[{i}].team_id references unknown team")
        crit = require_int(d["criticality"], f"deployments[{i}].criticality", 1, 5)
        wins = require_windows(d["windows"], f"deployments[{i}].windows")
        last_scan_day = d["last_scan_day"]
        if last_scan_day is not None:
            last_scan_day = require_int(last_scan_day, f"deployments[{i}].last_scan_day", 0, highest_day)
        raw_pkgs = d["packages"]
        if type(raw_pkgs) is not list:
            raise ValidationError(f"deployments[{i}].packages must be a list")
        if last_scan_day is None and len(raw_pkgs) > 0:
            raise ValidationError(f"deployments[{i}] cannot have packages without last_scan_day")
        pkgs: dict[str, str] = {}
        for j, p in enumerate(raw_pkgs):
            if type(p) is not dict:
                raise ValidationError(f"deployments[{i}].packages[{j}] must be an object")
            require_exact_keys(p, {"package", "version"}, f"deployments[{i}].packages[{j}]")
            pname = require_package(p["package"], f"deployments[{i}].packages[{j}].package")
            pver = p["version"]
            parse_version(pver, f"deployments[{i}].packages[{j}].version")
            if pname in pkgs:
                raise ValidationError(f"Duplicate package in deployments[{i}]")
            if (pname, pver) not in release_keys:
                raise ValidationError(f"deployments[{i}] runs unreleased {pname} {pver}")
            pkgs[pname] = pver
        dep_map[did] = pkgs
        deployments.append(
            {
                "deployment_id": did,
                "team_id": tid,
                "criticality": crit,
                "windows": wins,
                "packages": [{"package": k, "version": pkgs[k]} for k in sorted(pkgs)],
                "last_scan_day": last_scan_day,
            }
        )

    # Advisories
    raw_advs = doc["advisories"]
    if type(raw_advs) is not list:
        raise ValidationError("advisories must be a list")
    advisories: list[dict[str, Any]] = []
    adv_map: dict[str, dict[str, Any]] = {}
    for i, a in enumerate(raw_advs):
        if type(a) is not dict:
            raise ValidationError(f"advisories[{i}] must be an object")
        require_exact_keys(
            a,
            {
                "advisory_id",
                "package",
                "ranges",
                "severity",
                "likelihood",
                "published_day",
                "exploited_day",
            },
            f"advisories[{i}]",
        )
        aid = require_id(a["advisory_id"], f"advisories[{i}].advisory_id")
        if aid in adv_map:
            raise ValidationError(f"Duplicate advisory_id: {aid}")
        pkg = require_package(a["package"], f"advisories[{i}].package")
        raw_ranges = a["ranges"]
        if type(raw_ranges) is not list or not (1 <= len(raw_ranges) <= 10):
            raise ValidationError(f"advisories[{i}].ranges must have 1 to 10 items")
        ranges = [validate_range(r, f"advisories[{i}].ranges[{j}]") for j, r in enumerate(raw_ranges)]
        sev = require_int(a["severity"], f"advisories[{i}].severity", 0, 100)
        lik = require_int(a["likelihood"], f"advisories[{i}].likelihood", 0, 1000)
        pub_day = require_int(a["published_day"], f"advisories[{i}].published_day", 0, highest_day)
        exp_day = a["exploited_day"]
        if exp_day is not None:
            exp_day = require_int(exp_day, f"advisories[{i}].exploited_day", 0, highest_day)
        compiled_ranges = [
            {
                "introduced": r["introduced"],
                "fixed": r["fixed"],
                "introduced_tuple": parse_version(r["introduced"]) if r["introduced"] is not None else None,
                "fixed_tuple": parse_version(r["fixed"]) if r["fixed"] is not None else None,
            }
            for r in ranges
        ]
        adv_rec = {
            "advisory_id": aid,
            "package": pkg,
            "ranges": ranges,
            "compiled_ranges": compiled_ranges,
            "severity": sev,
            "likelihood": lik,
            "published_day": pub_day,
            "exploited_day": exp_day,
        }
        adv_map[aid] = adv_rec
        advisories.append(adv_rec)

    # Exposures
    raw_exps = doc["exposures"]
    if type(raw_exps) is not list:
        raise ValidationError("exposures must be a list")
    exposures: list[dict[str, Any]] = []
    exp_keys: set[tuple[str, str]] = set()
    for i, e in enumerate(raw_exps):
        if type(e) is not dict:
            raise ValidationError(f"exposures[{i}] must be an object")
        require_exact_keys(
            e,
            {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"},
            f"exposures[{i}]",
        )
        did = require_id(e["deployment_id"], f"exposures[{i}].deployment_id")
        aid = require_id(e["advisory_id"], f"exposures[{i}].advisory_id")
        pkg = require_package(e["package"], f"exposures[{i}].package")
        ver = e["version"]
        ver_tuple = parse_version(ver, f"exposures[{i}].version")
        opened_day = require_int(e["opened_day"], f"exposures[{i}].opened_day", 0, highest_day)
        fix_by = require_int(e["fix_by"], f"exposures[{i}].fix_by", 0)
        if did not in dep_map or aid not in adv_map:
            raise ValidationError(f"exposures[{i}] references unknown deployment or advisory")
        if (did, aid) in exp_keys:
            raise ValidationError(f"Duplicate exposure: ({did}, {aid})")
        adv_rec = adv_map[aid]
        if pkg != adv_rec["package"]:
            raise ValidationError(f"exposures[{i}].package mismatch")
        if dep_map[did].get(pkg) != ver:
            raise ValidationError(f"exposures[{i}] version does not match deployment packages")
        if not version_in_ranges(ver_tuple, adv_rec["compiled_ranges"]):
            raise ValidationError(f"exposures[{i}] version is not inside advisory ranges")
        if fix_by != opened_day + fix_window(adv_rec["severity"]):
            raise ValidationError(f"exposures[{i}].fix_by inconsistent with severity and opened_day")
        exp_keys.add((did, aid))
        exposures.append(
            {
                "deployment_id": did,
                "advisory_id": aid,
                "package": pkg,
                "version": ver,
                "opened_day": opened_day,
                "fix_by": fix_by,
            }
        )

    # Check completeness of exposures against current deployment packages & advisories
    for did, pkgs in dep_map.items():
        for aid, adv_rec in adv_map.items():
            pver = pkgs.get(adv_rec["package"])
            if pver is not None and version_in_ranges(parse_version(pver), adv_rec["compiled_ranges"]):
                if (did, aid) not in exp_keys:
                    raise ValidationError(f"Missing required open exposure ({did}, {aid})")

    # Plans
    raw_plans = doc["plans"]
    if type(raw_plans) is not list:
        raise ValidationError("plans must be a list")
    plans: list[dict[str, Any]] = []
    plan_days: set[int] = set()
    for i, pl in enumerate(raw_plans):
        if type(pl) is not dict:
            raise ValidationError(f"plans[{i}] must be an object")
        require_exact_keys(pl, {"day", "slots", "upgrades"}, f"plans[{i}]")
        pday = require_int(pl["day"], f"plans[{i}].day", 0, highest_day)
        slots = require_int(pl["slots"], f"plans[{i}].slots", 0, 1000)
        if pday in plan_days:
            raise ValidationError(f"Duplicate plan day: {pday}")
        raw_ups = pl["upgrades"]
        if type(raw_ups) is not list or len(raw_ups) > slots:
            raise ValidationError(f"plans[{i}].upgrades invalid")
        ups: list[dict[str, str]] = []
        up_pairs: set[tuple[str, str]] = set()
        for j, u in enumerate(raw_ups):
            if type(u) is not dict:
                raise ValidationError(f"plans[{i}].upgrades[{j}] must be an object")
            require_exact_keys(u, {"deployment_id", "package", "version"}, f"plans[{i}].upgrades[{j}]")
            udid = require_id(u["deployment_id"], f"plans[{i}].upgrades[{j}].deployment_id")
            upkg = require_package(u["package"], f"plans[{i}].upgrades[{j}].package")
            uver = u["version"]
            parse_version(uver, f"plans[{i}].upgrades[{j}].version")
            if udid not in dep_map:
                raise ValidationError(f"plans[{i}].upgrades[{j}] unknown deployment")
            if (upkg, uver) not in release_keys:
                raise ValidationError(f"plans[{i}].upgrades[{j}] unknown release")
            if (udid, upkg) in up_pairs:
                raise ValidationError(f"plans[{i}] duplicate (deployment_id, package)")
            up_pairs.add((udid, upkg))
            ups.append({"deployment_id": udid, "package": upkg, "version": uver})
        plan_days.add(pday)
        plans.append({"day": pday, "slots": slots, "upgrades": ups})

    # Idempotency records
    raw_idem = doc["idempotency_records"]
    if type(raw_idem) is not list:
        raise ValidationError("idempotency_records must be a list")
    idem_records: list[dict[str, Any]] = []
    idem_keys: set[tuple[str, str]] = set()
    valid_callers = {"feed", "scanner", "ops"} | {f"team:{tid}" for tid in team_ids}
    for i, rec in enumerate(raw_idem):
        if type(rec) is not dict:
            raise ValidationError(f"idempotency_records[{i}] must be an object")
        require_exact_keys(
            rec,
            {"caller", "key", "method", "path", "body_canonical", "status", "response_body"},
            f"idempotency_records[{i}]",
        )
        caller = require_nonempty_str(rec["caller"], f"idempotency_records[{i}].caller")
        if caller not in valid_callers:
            raise ValidationError(f"idempotency_records[{i}].caller invalid")
        key = rec["key"]
        if type(key) is not str or not (1 <= len(key) <= 200):
            raise ValidationError(f"idempotency_records[{i}].key invalid")
        if (caller, key) in idem_keys:
            raise ValidationError(f"Duplicate idempotency key for caller {caller}")
        method = rec["method"]
        if method != "POST":
            raise ValidationError(f"idempotency_records[{i}].method must be POST")
        path = require_nonempty_str(rec["path"], f"idempotency_records[{i}].path")
        body_canonical = rec["body_canonical"]
        if type(body_canonical) is not str:
            raise ValidationError(f"idempotency_records[{i}].body_canonical must be str")
        status = require_int(rec["status"], f"idempotency_records[{i}].status", 100, 599)
        response_body = rec["response_body"]
        if type(response_body) is not str:
            raise ValidationError(f"idempotency_records[{i}].response_body must be str")
        try:
            json.loads(response_body)
        except Exception as exc:
            raise ValidationError(f"idempotency_records[{i}].response_body must be valid JSON") from exc
        idem_keys.add((caller, key))
        idem_records.append(
            {
                "caller": caller,
                "key": key,
                "method": method,
                "path": path,
                "body_canonical": body_canonical,
                "status": status,
                "response_body": response_body,
            }
        )

    return {
        "highest_day": highest_day,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
        "used_tokens": sorted(used_tokens),
        "teams": teams,
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "exposures": exposures,
        "plans": plans,
        "idempotency_records": idem_records,
    }
