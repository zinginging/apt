"""Local lexical retrieval of ATT&CK techniques and defensive telemetry metadata."""
import json
import math
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path

TOKEN = re.compile(r"[a-z]+\d+(?:\.\d+)?|[a-z]+|\d+", re.I)
ALIASES = {
    "credential": "credentials lsass authentication 密码 凭据", "login": "logon ssh 登录",
    "persistence": "autostart startup scheduled 持久化", "registry": "注册表",
    "process": "execution processes 进程 执行", "network": "connection flow zeek 网络",
    "certificate": "tls ssl x509 证书", "module": "library dll image load 模块",
    "service": "systemd daemon 服务", "powershell": "pwsh", "script": "scripting bash 脚本",
    "discovery": "enumeration 发现", "lateral": "横向", "defense": "防御",
}


def terms(text):
    text = text.lower()
    result = TOKEN.findall(text)
    for key, aliases in ALIASES.items():
        if any(alias in text for alias in aliases.split()):
            result.append(key)
    return result


class Knowledge:
    def __init__(self):
        bundle = json.loads(Path(__file__).with_name("knowledge").joinpath("enterprise.json").read_bytes())
        self.tactics = frozenset(bundle["tactics"].values())
        self.docs = bundle["techniques"]
        self.index = []
        frequency = Counter()
        for doc in self.docs:
            words = terms(" ".join([doc["id"], *doc["tactics"], doc["title"], doc["title"],
                                    *doc["platforms"], *doc["analytics"], *doc["sources"]]))
            counts = Counter(words)
            self.index.append((counts, len(words)))
            frequency.update(counts.keys())
        self.avg = sum(size for _, size in self.index) / len(self.docs)
        self.idf = {w: math.log1p((len(self.docs) - n + .5) / (n + .5)) for w, n in frequency.items()}

    def search(self, query, hints=(), limit=4):
        words = set(terms(query))
        ranked = []
        for doc, (counts, length) in zip(self.docs, self.index):
            score = sum(self.idf[w] * counts[w] * 2.2 /
                        (counts[w] + 1.2 * (.25 + .75 * length / self.avg))
                        for w in words.intersection(counts))
            if not score:
                continue
            score += 12 * (doc["id"].lower() in words) + 2 * bool(set(hints).intersection(doc["tactics"]))
            ranked.append((-score, doc["id"], doc))
        found, families = [], set()
        for _, tid, doc in sorted(ranked):
            if tid.split(".")[0] in families:
                continue
            families.add(tid.split(".")[0])
            found.append({k: doc[k] for k in ("id", "title", "tactics", "url")})
            found[-1]["check"] = doc["analytics"][:1]
            found[-1]["telemetry"] = sorted(doc["sources"], key=lambda s: -len(words.intersection(terms(s))))[:3]
            if len(found) == limit:
                break
        return found


@lru_cache(maxsize=1)
def knowledge():
    return Knowledge()
