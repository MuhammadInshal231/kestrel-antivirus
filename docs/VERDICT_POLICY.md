# Kestrel Verdict Policy & Ceilings

Every scanned file is assigned a provenance class before its final verdict is computed. The provenance class imposes a hard verdict ceiling so that a single weak heuristic or dual-use capability never accuses a genuine system file.

| Provenance Class | Meaning | Maximum Verdict (Ceiling) | Override Condition |
|---|---|---|---|
| `SYSTEM_VERIFIED` | Owned by a dpkg package and MD5 matches | `NOTED` (non-executable) / `LOW_RISK` (dual-use executable); never `SUSPICIOUS` or `MALICIOUS` | Known-bad hash match in signature DB |
| `PIP_VERIFIED` | Verified against `dist-info/RECORD` SHA-256 | `NOTED` (non-executable) / `LOW_RISK` (dual-use executable); never `SUSPICIOUS` or `MALICIOUS` | Known-bad hash match in signature DB |
| `SYSTEM_CONFIG_EDITED` | Package-owned `/etc` conffile edited by admin | Informational (`CLEAN` / `NOTED`), never `+60` | Known-bad hash match in signature DB |
| `SYSTEM_UNVERIFIABLE` | Owned by a package without `md5sums` | `SUSPICIOUS` (Check) | Two or more independent strong signal families agree, or known-bad hash |
| `GENERATED_CACHE` | Unowned system cache validated by magic/structure | `SUSPICIOUS` (Check) | Two or more independent strong signal families agree, or known-bad hash |
| `UNOWNED_IN_SYSTEM_PATH` | Unowned file inside `/usr`, `/bin`, `/sbin`, `/lib*`, `/etc`, `/opt` | `SUSPICIOUS` (Check) | Two or more independent strong signal families agree, or known-bad hash |
| `SYSTEM_MODIFIED` | Non-conffile package file whose MD5 differs | Full scoring (`+60` bonus), alert-only (never auto-quarantined) | N/A |
| `USER_FILE` | File outside system prefixes | Full scoring (`MALICIOUS` / Checkmate) | Requires known-bad hash/EICAR or >=2 independent strong signal families |
