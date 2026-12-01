"""Normalize passive host and network telemetry into evidence and correlation keys."""
from __future__ import annotations

import base64
import ipaddress
import math
import re
from datetime import datetime, timezone
from functools import lru_cache
from urllib.parse import unquote
from xml.etree import ElementTree

FIELD_SEP = re.compile(r"[^a-z0-9]")
RFC5424 = re.compile(r"^<\d+>\d+ (\S+) (\S+) (\S+) (\S+) \S+ \S+ (.*)", re.S)
SYSLOG = re.compile(r"^(?:<\d+>)?(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d+\s+[\d:]+)\s+(\S+)\s+([\w./-]+)(?:\[(\d+)\])?:\s*(.*)", re.S)
WEB = re.compile(r'^([\da-fA-F:.]+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]+)"')
URL_HOST = re.compile(r"https?://(?:[^/@\s]+@)?([a-z0-9.-]+)(?=[:/\s'\"?]|$)")
PLACEHOLDERS = {"", "-", "0", "::", "::1", "0.0.0.0", "127.0.0.1", "localhost", "none", "null", "unknown", "{00000000-0000-0000-0000-000000000000}"}


ENCODED = re.compile(r"(?i)(?:^|\s)-(?:enc|enco|encodedcommand)\s+([a-z0-9+/=]{12,})(?=\s|$)")
CMDLET = re.compile(r"\b[a-z]+-[a-z]+\b")
READ_ONLY = {"get-childitem", "get-eventlog", "get-winevent", "get-scheduledtask",
             "get-service", "get-process", "where-object", "measure-object",
             "select-object", "sort-object", "format-table"}


def inspect_command(value):
    """Decode command text for static classification without evaluating it."""
    match = ENCODED.search(value)
    if not match or len(match[1]) > 65536:
        return value
    try:
        decoded = base64.b64decode(match[1], validate=True).decode("utf-16-le").strip()
    except ValueError:
        return value
    lowered = decoded.lower()
    cmdlets = set(CMDLET.findall(lowered))
    simple_inventory = (
        lowered.startswith("get-") and cmdlets and cmdlets <= READ_ONLY
        and not any(c in lowered for c in (";", "&", "`", "$(", "::", "http", ">", "invoke"))
    )
    prefix = " inventory " if simple_inventory else " encodedcommand "
    return value[:match.start()] + prefix + decoded + value[match.end():]


@lru_cache(maxsize=4096)
def field_name(key):
    return FIELD_SEP.sub("", key.lower())


def flatten(data, out):
    for key, value in data.items():
        if isinstance(value, dict):
            flatten(value, out)
        elif isinstance(value, (int, float, str)):
            out[field_name(key)] = str(value)
        elif isinstance(value, list):
            out[field_name(key)] = " ".join(str(v) for v in value if isinstance(v, (str, int)))


def xml_fields(raw):
    out = {}
    try:
        event = ElementTree.fromstring(raw)
    except ElementTree.ParseError:
        return {"rawtext": raw}
    for node in event.iter():
        tag = node.tag.rsplit("}", 1)[-1]
        if tag == "TimeCreated":
            out["timestamp"] = node.get("SystemTime", "")
        elif node.text and node.text.strip():
            out[field_name(node.get("Name") or tag)] = node.text.strip()
    return out


def seconds(value, milliseconds=False):
    if not value:
        return None
    try:
        numeric = float(value)
        if math.isfinite(numeric):
            return numeric / 1000 if milliseconds or numeric > 1e11 else numeric
        return None
    except ValueError:
        pass
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            date = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            return None
    if date.tzinfo is None:
        date = date.replace(tzinfo=timezone.utc)
    return date.timestamp()


def pid(value):
    try:
        number = int(value, 16 if value.lower().startswith("0x") else 10)
        return str(number) if number > 4 else ""
    except ValueError:
        return ""


def normalize(record):
    path = record.get("_source_path", "").split("/")
    source = path[-1].lower()
    host = path[1] if len(path) >= 3 else ""
    raw = str(record.get("raw_text", ""))
    if source.endswith(".xml") or raw.lstrip().startswith("<Event"):
        fields = xml_fields(raw)
    else:
        fields = {}
        flatten({k: v for k, v in record.items() if k != "_source_path"}, fields)
    if source.endswith(".bash_history"):
        fields["user"] = source.removesuffix(".bash_history")
        source = "bash_history"
    elif raw and (match := RFC5424.match(raw)):
        fields.update(hostname=match[2], pid=match[4], rawtext=match[5], timestamp=match[1])
    elif raw and (match := SYSLOG.match(raw)):
        fields.update(hostname=match[2], pid=match[4] or "", rawtext=match[5], timestamp=match[1])
    elif raw and (match := WEB.match(raw)):
        fields.update(clientip=match[1], timestamp=match[2], uri=match[3])
    for name in ("commandline", "processcommandline", "cmdline", "rawtext"):
        if "-" in fields.get(name, "") and "enc" in fields[name].lower():
            fields[name] = inspect_command(fields[name])

    def get(*names):
        return next((fields[k].lower().strip() for k in names if fields.get(k)), "")
    host = (get("hostname", "computer", "computername") or host.lower()).rstrip(".")
    if host and not host.replace(".", "").isdigit():
        host = host.split(".")[0]
    user = get("principal", "user", "subjectusername", "targetusername", "username")
    stamp = (seconds(fields.get("timestampms"), milliseconds=True)
             if fields.get("timestampms") else seconds(fields.get("timestamp") or fields.get("ts") or fields.get("utctime")))
    # Parent commands describe an earlier action. Use the current command for classification.
    evidence_fields = (
        "commandline", "processcommandline", "cmdline", "command", "scriptblocktext",
        "image", "newprocessname", "processname", "exe", "application", "imagepath",
        "targetfilename", "targetobject", "targetimage", "objectname", "servicename",
        "servicefilename", "taskcontent", "query", "uri", "url", "filename", "path",
        "imageloaded", "filepath", "targetimagepath", "name", "message", "rawtext", "useragent", "subject", "action",
        "registrykey", "registrypath", "arguments", "relativetargetname", "request",
    )
    text = "\n".join(dict.fromkeys(get(k) for k in evidence_fields if fields.get(k)))
    if "%" in text and ("uri" in fields or "url" in fields):
        text = unquote(text)
    module = get("imageloaded") or (get("filepath") if get("object") == "module" else "")
    process = get("image", "imagepath")
    if module and process and "\\" in module and module.rpartition("\\")[0] == process.rpartition("\\")[0]:
        directory, _, dll = module.rpartition("\\")
        if dll.endswith(".dll") and (
            "\\downloads\\" in directory or (dll in {"version.dll", "winhttp.dll", "wininet.dll", "cryptbase.dll", "dbghelp.dll"} and "\\windows\\" in directory and "\\system32" not in directory and "\\syswow64" not in directory)
        ):
            text += "\nlocal proxy-library load"
    if source == "x509.json":
        subject = get("certificatesubject")
        if subject.startswith("cn=") and subject == get("certificateissuer"):
            try:
                if ipaddress.ip_address(subject[3:]).is_global:
                    text += "\nself-issued public-ip certificate"
            except ValueError:
                pass
    parent = get("parentimage", "parentprocessname", "parentimagepath", "parentpath")
    event_id = get("eventid")
    keys = set()
    def add(kind, *values):
        if all(v and v not in PLACEHOLDERS for v in values):
            keys.add((kind, *values))
    add("guid", host, get("processguid"))
    if source == "ecar.json":
        actor = get("objectid") if get("object") == "process" and get("action") in {"create", "terminate"} else get("actorid")
        add("guid", host, actor)
    session = (get("targetlogonid", "logonid") if event_id == "4624"
               else get("logonid", "subjectlogonid", "targetlogonid"))
    proc = pid(get("newprocessid", "pid", "processid"))
    if session not in {"0x3e7", "0x3e5", "0x3e4", "0x0"}:
        add("session", host, session)
        add("instance", host, session, proc, get("image", "imagepath", "newprocessname", "processname"))
    # Zeek identifiers are case-sensitive across sensors and log types.
    if source == "x509.json":
        add("fuid", fields.get("id", ""))
    for value in fields.get("certchainfuids", "").split():
        add("fuid", value)
    add("pid", host, proc)
    add("parent_guid", host, get("parentprocessguid"))
    add("parent_pid", host, pid(get("ppid", "parentprocessid")))
    add("uid", fields.get("uid", ""))
    for name in ("fuids", "fuid", "respfilefuids", "origfilefuids"):
        for value in fields.get(name, "").split():
            add("fuid", value)
    for value in fields.get("connuids", "").split():
        add("uid", value)
    add("domain", get("query", "servername", "host", "destinationhostname").rstrip("."))
    for value in URL_HOST.findall(text):
        add("domain", value.rstrip("."))
    origin = get("idorigh", "sourceip", "srcip", "clientip", "sourceaddress", "ipaddress")
    dest = get("idresph", "destinationip", "destip", "dstip", "destinationaddress")
    port = get("idrespp", "destinationport", "destport", "dstport")
    add("flow", origin, dest, port)
    add("transport", origin, get("idorigp", "srcport", "sourceport"), dest, port)
    add("account", host, user)
    add("host", host)
    launch = (event_id in {"1", "4688"} and source.endswith(".xml")) or (get("object") == "process" and get("action") == "create")
    image = get("image", "newprocessname", "imagepath") if launch else ""
    return text, parent, event_id, source, stamp, sorted(keys), image
