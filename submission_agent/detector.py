"""Behavioral hints for retrieval. The model adjudicates all submitted evidence."""
import re
from functools import lru_cache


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
