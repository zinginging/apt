"""Deterministic, scene-local detection and bounded evidence correlation."""
from __future__ import annotations

import json
import re
from bisect import bisect_left
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryFile

from .events import normalize
from .background import profile_keys, signature


# Scores below seven require corroborating evidence in the same scene.
SIGNATURES = [
    ("TA0005", 9, r"local proxy-library load"),
    ("TA0011", 8, r"self-issued public-ip certificate"),
    ("TA0001", 8, r"(?:/\.\./|\.\./\.\./|/etc/passwd\?|(?:cmd|powershell)(?:\.exe)?\s+/c\b.*(?:cgi|wwwroot)|\bwebshell\b)"),
    ("TA0002", 9, r"\b(?:frombase64string|invoke-expression|downloadstring)\b|\b(?:powershell|pwsh)(?:\.exe)?[^\n]{0,180}\s-(?:enc|enco)\s+[a-z0-9+/=]{12,}"),
    ("TA0002", 8, r"\bencodedcommand\b"),
    ("TA0002", 8, r"\b(?:mshta|regsvr32)(?:\.exe)?[^\n]{0,150}https?://|\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:ba)?sh\b|\bwmic\b[^\n]{0,120}\bprocess\s+call\s+create\b"),
    ("TA0002", 4, r"\b(?:powershell|pwsh)(?:\.exe)?[ \t]+[^\n]+|\brundll32(?:\.exe)?\s+\S+"),
    ("TA0003", 8, r"\\currentversion\\run(?:once)?\b|\b(?:schtasks(?:\.exe)?\s+/create|sc(?:\.exe)?\s+create)\b[^\n]*(?:\\(?:temp|appdata|users\\public)\\|powershell|cmd\.exe)|(?:echo|cat|tee|>>)[^\n]{0,180}(?:authorized_keys|/etc/cron\.)"),
    ("TA0003", 4, r"\bschtasks(?:\.exe)?\s+/create\b|\bcrontab\s+-e\b|\bsystemctl\s+enable\b"),
    ("TA0004", 9, r"\b(?:fodhelper|eventvwr)\.exe[^\n]{0,100}(?:bypass|ms-settings)|\b(?:getsystem|seimpersonateprivilege\s+abuse|uac\s+bypass)\b|/etc/sudoers\.d/[^\s]+[^\n]{0,100}nopasswd|nopasswd[^\n]{0,100}/etc/sudoers"),
    ("TA0005", 9, r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\bset-mppreference\s+-disablerealtimemonitoring\b|\bauditpol\b[^\n]{0,170}/(?:success|failure):disable|\bhistory\s+-c\b|/dev/null\s*>\s*/var/log/"),
    ("TA0006", 10, r"\b(?:mimikatz|sekurlsa|lsadump|secretsdump|nanodump|lazagne|dcsync)\b|\bcomsvcs(?:\.dll)?[^\n]{0,100}\bminidump\b|\bprocdump\S*[^\n]{0,100}\blsass\b|\breg(?:\.exe)?\s+save\s+\S*\\(?:sam|security)\b|\b(?:cat|unshadow)\s+[^\n]{0,100}/etc/shadow\b"),
    ("TA0007", 8, r"\b(?:bloodhound|sharphound|adfind|powerview|ldapdomaindump)\b|\bnltest(?:\.exe)?\s+/(?:dclist|domain_trusts)|\bnet(?:1|\.exe)?\s+group\b[^\n]{0,80}/domain"),
    ("TA0007", 4, r"\b(?:whoami|systeminfo|ipconfig|hostnamectl|netstat|tasklist)(?:\.exe)?\b|\b(?:get-adcomputer|get-aduser|get-domaincomputer)\b|\bnet(?:\.exe)?\s+(?:user|view|group)\b|\buname\s+-a\b"),
    ("TA0008", 9, r"\b(?:psexec|psexesvc|paexec|wmiexec|smbexec|evil-winrm)\b|\bwmic(?:\.exe)?\s+/node:"),
    ("TA0008", 4, r"\binvoke-command\b[^\n]{0,200}-computername\b|\\\\[^\\\s]+\\(?:admin|c)\$|\benter-pssession\b|\bssh\s+\S+@\S+"),
    ("TA0009", 8, r"\b(?:screenshot|keylog(?:ger|ging)?|clipboard capture)\b[^\n]{0,80}(?:\.png|\.log|capture|collect)|\b(?:7z|tar|rar)\b[^\n]{0,180}(?:ntds\.dit|/etc/shadow|login data)"),
    ("TA0009", 4, r"\b(?:7z(?:\.exe)?\s+a|tar\s+-[a-z]*c[a-z]*f|compress-archive)\b"),
    ("TA0010", 9, r"\b(?:rclone(?:\.exe)?\s+(?:copy|sync|move)\s+[^\n]{1,180}\s+[a-z0-9_-]+:|exfiltrat(?:e|ion))\b"),
    ("TA0010", 5, r"\b(?:curl\b[^\n]{0,120}(?:--upload-file|\s-t\s)|scp\s+\S+\s+\S+@)"),
    ("TA0011", 9, r"\b(?:cobalt\s*strike|meterpreter|dns tunneling|c2-channel|command_and_control|callback to controller|beacon interval|sliver implant)\b|/dev/tcp/[^\s]+|\b(?:nc|ncat)\s+[^\n]{0,120}\s-e\s+"),
    ("TA0011", 4, r"\b(?:certutil(?:\.exe)?[^\n]{0,120}-urlcache|bitsadmin(?:\.exe)?[^\n]{0,120}/transfer|(?:curl|wget)\s+[^\n]{0,160}https?://)"),
    ("TA0040", 10, r"\bvssadmin(?:\.exe)?\s+delete\s+shadows\b|\bwbadmin(?:\.exe)?\s+delete\s+catalog\b|\bbcdedit\b[^\n]{0,120}recoveryenabled\s+no\b"),
]
RULES = [(ta, score, re.compile(expr)) for ta, score, expr in SIGNATURES]
OFFICE = re.compile(r"(?:^|[\\/])(?:winword|excel|outlook|powerpnt)\.exe$")
SHELL = re.compile(r"\b(?:powershell|pwsh|cmd|wscript|mshta)(?:\.exe)?\b")
WEAK_EVENTS = {"4698": "TA0003", "7045": "TA0003", "4697": "TA0003",
               "4720": "TA0003", "4648": "TA0008", "4728": "TA0004", "4732": "TA0004"}


@lru_cache(maxsize=16384)
def classify(text, parent, event_id, source):
    hits = {}
    for tactic, strength, rule in RULES:
        if strength > hits.get(tactic, (0, ""))[0] and (match := rule.search(text)):
            # A successfully decoded command provides inspectable evidence. Encoding
            # alone is weak; other rules can still identify the decoded behavior.
            if match[0] == "encodedcommand" and " encodedcommand " in text:
                strength = 4
            if strength > hits.get(tactic, (0, ""))[0]:
                hits[tactic] = (strength, match[0][:80])
    if OFFICE.search(parent) and SHELL.search(text):
        hits["TA0002"] = (9, "office-child")
        hits["TA0001"] = (7, "office-child")
    if "sysmon" not in source and event_id == "1102":
        hits["TA0005"] = (10, "audit-cleared")
    if event_id in WEAK_EVENTS:
        hits.setdefault(WEAK_EVENTS[event_id], (4, event_id))
    return hits


# Maximum time difference (seconds) and maximum extra records per matching anchor.
LIMITS = {"instance": (86400, 20), "guid": (86400, 30), "pid": (90, 12), "session": (3600, 20), "uid": (3600, 32),
          "fuid": (3600, 20), "domain": (120, 8), "flow": (30, 6), "transport": (30, 8),
          "account": (120, 4), "host": (45, 3)}
IDENTITIES = {"uid", "fuid", "guid"}


USER_EXEC = re.compile(r"(?:\\downloads\\|\\windows\\templates\\|/tmp/|/var/tmp/|/dev/shm/)[^\n]*\.(?:exe|dll|vbs|bat|cmd|ps1|sh)\b")
STAGED_COPY = re.compile(r"\b(?:copy|move|xcopy)\s[^\n]{1,220}\\(?:windows|program files)\\[^\n]{1,100}\.(?:dll|exe|dat)\b")
CONFIG_DUMP = re.compile(r"\b(?:show|export)\s+(?:running[- ]config|configuration)\b")


def apply_launch_evidence(hits, text, image, profile):
    if USER_EXEC.search(text):
        hits.setdefault("TA0002", (8, "user-directory-execution"))
    if STAGED_COPY.search(text):
        hits.setdefault("TA0005", (9, "system-file-replacement"))
        hits.setdefault("TA0002", (7, "system-file-replacement"))
    if re.search(r"\b(?:copy|move|xcopy)\s[^\n]{1,240}\\windows\\systemresources\\", text):
        hits.setdefault("TA0005", (8, "protected-resource-replacement"))
    if CONFIG_DUMP.search(text):
        hits.setdefault("TA0112", (8, "device-configuration"))
    if signature("image:" + image) not in profile and (
        image.startswith("/usr/local/bin/") or "\\windows\\" in image and "\\system32\\" not in image
    ):
        hits.setdefault("TA0002", (7, "unusual-installed-executable"))


def find_anchor(times, stamp, kind):
    if stamp is None or not times:
        return None
    pos = bisect_left(times, stamp)
    nearby = times[max(0, pos - 1):pos + 1]
    match = min(nearby, key=lambda t: abs(t - stamp))
    return match if abs(match - stamp) <= LIMITS[kind][0] else None


def analyze_records(records):
    profile = set(json.loads(Path(__file__).with_name("background.json").read_bytes()))
    selected = set()
    tactics = defaultdict(list)
    anchors = defaultdict(set)

    def select(rid, source, hits, bonus=0):
        selected.add(rid)
        for tactic, (strength, signal) in hits.items():
            if strength + bonus >= 7:
                tactics[tactic].append((strength + bonus, signal, source, rid))

    # Spool only compact join fields. Raw event bodies are released once parsed.
    with TemporaryFile(mode="w+t", encoding="utf-8") as spool:
        for rid, record in records:
            text, parent, event_id, source, stamp, keys, image = normalize(record)
            hits = classify(text, parent, event_id, source)
            if image or hits:
                full, launch = profile_keys(text, source, event_id)
                if full in profile or (launch in profile and not text.endswith("local proxy-library load")):
                    hits = {}
                elif image:
                    hits = dict(hits)
                    apply_launch_evidence(hits, text, image, profile)
            seed = any(value[0] >= 7 for value in hits.values())
            if seed:
                select(rid, source, hits)
                for key in keys:
                    if key[0] in LIMITS:
                        anchors[key].add(stamp)
            if keys and not seed:
                spool.write(json.dumps((rid, source, stamp, keys, hits), separators=(",", ":")) + "\n")

        if anchors:
            # Identity keys can also link records without a timestamp; PIDs cannot.
            times = {k: sorted(t for t in v if t is not None) for k, v in anchors.items()}
            pending = {}
            spool.seek(0)
            for line in spool:
                rid, source, stamp, keys, hits = json.loads(line)
                for raw in keys:
                    kind, *parts = raw
                    kind = kind.removeprefix("parent_")
                    key = (kind, *parts)
                    if key not in times or (kind in {"host", "account"} and not hits):
                        continue
                    moment = find_anchor(times[key], stamp, kind)
                    if moment is None and not (kind in IDENTITIES and (stamp is None or None in anchors[key])):
                        continue
                    bucket = pending.setdefault((key, moment), [])
                    cap = LIMITS[kind][1]
                    if len(bucket) <= cap:
                        bucket.append((rid, source, hits, keys))
            relays = defaultdict(set)
            for (key, moment), rows in pending.items():
                if len(rows) > LIMITS[key[0]][1]:
                    continue
                for rid, source, hits, keys in rows:
                    if rid not in selected:
                        select(rid, source, hits, bonus=3)
                    if key[0] in {"domain", "flow", "uid", "fuid"}:
                        for other in keys:
                            if other[0] in {"uid", "fuid", "transport"}:
                                relays[tuple(other)].add(moment)
            # One more exact Zeek connection/file join links DNS/HTTP/file evidence.
            if relays:
                related = defaultdict(list)
                spool.seek(0)
                for line in spool:
                    rid, source, stamp, keys, hits = json.loads(line)
                    if rid in selected:
                        continue
                    for key in map(tuple, keys):
                        if key not in relays:
                            continue
                        if key[0] == "transport" and not any(
                            t is not None and stamp is not None and abs(t - stamp) <= 30 for t in relays[key]
                        ):
                            continue
                        if len(related[key]) <= LIMITS[key[0]][1]:
                            related[key].append((rid, source, hits))
                for key, rows in related.items():
                    if len(rows) <= LIMITS[key[0]][1]:
                        for row in rows:
                            if row[0] not in selected:
                                select(*row, bonus=3)

    evidence = {}
    for tactic, items in tactics.items():
        # Prefer distinct observations at equal confidence before filling unused slots.
        ranked = sorted(items, key=lambda r: (-r[0], r[3]))
        candidates = []
        used = set()
        for score in sorted({r[0] for r in ranked}, reverse=True):
            group = [r for r in ranked if r[0] == score]
            for _, signal, source, rid in group:
                if (signal, source) not in used:
                    used.add((signal, source))
                    candidates.append(rid)
                if len(candidates) == 3:
                    break
            for _, _, _, rid in group:
                if len(candidates) == 3:
                    break
                if rid not in candidates:
                    candidates.append(rid)
            if len(candidates) == 3:
                break
        evidence[tactic] = candidates
    return {"ta_physical_ids": evidence, "physical_id_set": sorted(selected)}
