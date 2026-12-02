"""Build the offline defensive catalog from a local Enterprise ATT&CK STIX bundle."""
import argparse
import json
from collections import defaultdict
from pathlib import Path


def build(bundle):
    objects = {o["id"]: o for o in bundle["objects"]
               if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    tactics = {o["x_mitre_shortname"]: o["external_references"][0]["external_id"]
               for o in objects.values() if o["type"] == "x-mitre-tactic"}
    strategies = defaultdict(list)
    for rel in objects.values():
        if rel.get("relationship_type") == "detects" and rel["source_ref"] in objects:
            strategies[rel["target_ref"]].append(objects[rel["source_ref"]])
    docs = []
    for tech in objects.values():
        if tech["type"] != "attack-pattern":
            continue
        ref = next(r for r in tech["external_references"] if r["source_name"] == "mitre-attack")
        signals, sources = set(), set()
        for strategy in strategies[tech["id"]]:
            signals.add(strategy["name"])
            for aid in strategy.get("x_mitre_analytic_refs", []):
                for log in objects.get(aid, {}).get("x_mitre_log_source_references", []):
                    component = objects.get(log["x_mitre_data_component_ref"], {}).get("name")
                    sources.update(v for v in (component, log.get("name"), log.get("channel")) if v)
        docs.append(dict(id=ref["external_id"], title=tech["name"], url=ref["url"],
                         tactics=sorted({tactics[p["phase_name"]] for p in tech["kill_chain_phases"]
                                        if p["phase_name"] in tactics}),
                         platforms=tech.get("x_mitre_platforms", []),
                         analytics=sorted(signals), sources=sorted(sources)))
    collection = next(o for o in objects.values() if o["type"] == "x-mitre-collection")
    return dict(version=collection["x_mitre_version"], tactics=tactics,
                techniques=sorted(docs, key=lambda d: d["id"]))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("bundle", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    args.output.write_text(json.dumps(build(json.loads(args.bundle.read_bytes())),
                                      ensure_ascii=False, separators=(",", ":")) + "\n")
