"""Build a compact normal-behavior profile from patterns shared by multiple scenes."""
import argparse
import json
from collections import Counter
from pathlib import Path

from submission_agent.background import profile_keys, signature
from submission_agent.detector import classify
from submission_agent.events import normalize
from submission_agent.runner import load_indexed_records


def build(scenedirs):
    counts = Counter()
    for scene in scenedirs:
        patterns = set()
        for _, record in load_indexed_records(scene / "Label_Index.json", scene / "data"):
            text, parent, eid, source, stamp, keys, image = normalize(record)
            if image:
                patterns.add(signature("image:" + image))
            if not image and not classify(text, parent, eid, source):
                continue
            full, launch = profile_keys(text, source, eid)
            patterns.add(full)
            if image:
                patterns.add(launch)
        counts.update(patterns)
    return sorted(key for key, count in counts.items() if count >= 2)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    cli.add_argument("scenes", nargs="+", type=Path)
    args = cli.parse_args()
    args.output.write_text(json.dumps(build(args.scenes), separators=(",", ":")) + "\n")
