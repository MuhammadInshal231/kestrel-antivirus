import hashlib
import json
import os
import re
from datetime import datetime


DEFAULT_RESULTS_DIR = os.path.expanduser("~/Documents/Kestrel_Results")
CONFIG_PATH = os.environ.get("KESTREL_CONFIG_PATH") or os.path.expanduser("~/.config/kestrel/config.json")


def _cfg_path() -> str:
    return os.environ.get("KESTREL_CONFIG_PATH") or CONFIG_PATH


def get_results_dir() -> str:
    env_dir = os.environ.get("KESTREL_RESULTS_DIR", "").strip()
    if env_dir:
        return os.path.expanduser(env_dir)
    try:
        cp = _cfg_path()
        if os.path.isfile(cp):
            with open(cp, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            rd = str(cfg.get("results_dir", "")).strip()
            if rd:
                return os.path.expanduser(rd)
    except Exception:
        pass
    return DEFAULT_RESULTS_DIR


def set_results_dir(path: str) -> None:
    cp = _cfg_path()
    os.makedirs(os.path.dirname(cp), mode=0o700, exist_ok=True)
    cfg = {}
    try:
        if os.path.isfile(cp):
            with open(cp, "r", encoding="utf-8") as f:
                cfg = json.load(f)
    except Exception:
        cfg = {}
    cfg["results_dir"] = path
    with open(cp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)


def ensure_results_dir(results_dir: str | None = None) -> str:
    d = results_dir or get_results_dir()
    os.makedirs(d, mode=0o700, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def sanitize_scan_target(target: str | list[str], full_scan: bool = False) -> str:
    if full_scan:
        return "full-scan"
    if isinstance(target, list):
        if len(target) > 1:
            return "multiple-targets"
        target = target[0] if target else "scan"
    t = str(target).strip()
    if t == "/":
        return "root"
    home = os.path.expanduser("~").rstrip("/")
    if home and (t == home or t.startswith(home + "/")):
        t = "home" + t[len(home):]
    t = t.lstrip("/")
    t = t.replace("/", "_")
    t = re.sub(r"[^A-Za-z0-9._-]", "_", t)
    t = re.sub(r"_+", "_", t).strip("_")
    if not t:
        t = "scan"
    if len(t) > 80:
        short_hash = hashlib.sha256(str(target).encode("utf-8", errors="replace")).hexdigest()[:8]
        t = t[:80].rstrip("_") + "_" + short_hash
    return t


def build_export_paths(target: str | list[str], results_dir: str | None = None, full_scan: bool = False, now: datetime | None = None) -> tuple[str, str]:
    d = ensure_results_dir(results_dir)
    dt = now or datetime.now()
    stamp = dt.strftime("%Y-%m-%d_%H%M")
    slug = sanitize_scan_target(target, full_scan=full_scan)
    base = f"kestrel_{slug}_{stamp}"
    json_path = os.path.join(d, f"{base}.json")
    idx = 2
    while os.path.exists(json_path) or os.path.exists(os.path.join(d, f"{base}_summary.txt")):
        cand = f"{base}_{idx}"
        json_path = os.path.join(d, f"{cand}.json")
        if not os.path.exists(json_path) and not os.path.exists(os.path.join(d, f"{cand}_summary.txt")):
            base = cand
            break
        idx += 1
    summary_path = os.path.join(d, f"{base}_summary.txt")
    return json_path, summary_path


def write_scan_export(
    target: str | list[str],
    items: list[dict],
    total_scanned: int | None = None,
    duration_sec: float = 0.0,
    results_dir: str | None = None,
    full_scan: bool = False,
) -> tuple[str, str]:
    json_path, summary_path = build_export_paths(target, results_dir=results_dir, full_scan=full_scan)
    home = os.path.expanduser("~")
    sanitized = []
    for it in items:
        cp = dict(it)
        p = str(cp.get("path", cp.get("file", "")))
        if home and p.startswith(home):
            cp["path"] = "$HOME" + p[len(home):]
        sanitized.append(cp)

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(sanitized, f, indent=2)

    total = total_scanned if total_scanned is not None else len(items)
    verdict_counts = {"CLEAN": 0, "LOW_RISK": 0, "NOTED": 0, "SUSPICIOUS": 0, "MALICIOUS": 0, "UNSCANNED": 0, "SKIPPED": 0}
    prov_counts = {
        "SYSTEM_VERIFIED": 0, "SYSTEM_MODIFIED": 0, "SYSTEM_DIVERTED": 0,
        "UNOWNED_IN_SYSTEM_PATH": 0, "USER_FILE": 0,
    }
    rule_hits: dict[str, dict] = {}
    for it in items:
        v = str(it.get("verdict", "CLEAN")).upper()
        if "LOW_RISK" in v:
            verdict_counts["LOW_RISK"] += 1
        elif "NOTED" in v:
            verdict_counts["NOTED"] += 1
        elif "SKIPPED" in v:
            verdict_counts["SKIPPED"] += 1
        elif v in verdict_counts:
            verdict_counts[v] += 1
        else:
            verdict_counts["CLEAN"] += 1

        pv = str(it.get("provenance", "USER_FILE"))
        if pv in prov_counts:
            prov_counts[pv] += 1

        for ym in it.get("yara_matches", []):
            rname = str(ym.get("rule", ""))
            if not rname:
                continue
            ent = rule_hits.setdefault(rname, {"mode": ym.get("mode", "active"), "count": 0, "examples": []})
            ent["count"] += 1
            p = str(it.get("path", it.get("file", "")))
            if p and len(ent["examples"]) < 3 and p not in ent["examples"]:
                ent["examples"].append(p)

    scanned_total = total - verdict_counts["UNSCANNED"] - verdict_counts["SKIPPED"]
    pct_clean = (100.0 * verdict_counts["CLEAN"] / scanned_total) if scanned_total > 0 else 100.0
    fps = (total / duration_sec) if duration_sec > 0 else 0.0
    noted_findings = [
        {
            "path": it.get("path", it.get("file", "")),
            "package": it.get("package", ""),
            "details": it.get("details", ""),
            "yara_matches": it.get("yara_matches", []),
        }
        for it in items
        if str(it.get("verdict", "")).upper() in ("CLEAN", "SAFE")
        and (it.get("yara_matches") or "dual-use" in str(it.get("details", "")).lower())
    ]
    lines = [
        "Kestrel Scan Summary",
        "====================",
        f"Scanned Path      : {target}",
        f"Date & Time       : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "Kestrel Version   : 0.9.0",
        "Rules Version     : 0.9.0",
        "Signatures Version: 1.0.0",
        f"Total Files       : {total}",
        f"CLEAN             : {verdict_counts['CLEAN']}",
        f"LOW_RISK          : {verdict_counts['LOW_RISK']}",
        f"NOTED             : {verdict_counts['NOTED']}",
        f"SUSPICIOUS        : {verdict_counts['SUSPICIOUS']}",
        f"MALICIOUS         : {verdict_counts['MALICIOUS']}",
        f"UNSCANNED         : {verdict_counts['UNSCANNED']}",
        f"SKIPPED           : {verdict_counts['SKIPPED']}",
        f"Percent Clean     : {pct_clean:.1f}%",
        f"Scan Duration     : {duration_sec:.3f}s",
        f"Files Per Second  : {fps:.1f}",
        "",
        "Provenance Counts:",
    ]
    for k, v in prov_counts.items():
        lines.append(f"  {k:<24}: {v}")
    lines.append("")
    lines.append("YARA Rule Report:")
    if not rule_hits:
        lines.append("  (no YARA rule matches)")
    else:
        for rname, info in sorted(rule_hits.items()):
            ex = ", ".join(info["examples"])
            lines.append(f"  {rname} | mode={info['mode']} | hits={info['count']} | examples={ex}")

    with open(summary_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    return json_path, summary_path
