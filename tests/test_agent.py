import base64
import json
import tempfile
import unittest
from pathlib import Path

from submission_agent.detector import classify
from submission_agent.evidence import Evidence
from submission_agent.events import normalize
from submission_agent.retrieval import knowledge
from submission_agent.runner import load_indexed_records


class LogEvidenceTests(unittest.TestCase):
    def test_logical_record_numbers_in_shuffled_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            scene = Path(tmp)
            host = scene / "data" / "host"
            host.mkdir(parents=True)
            (host / "history.bash_history").write_text("#100\necho one\necho two\n#102\npwd\n")
            event = "<Event><System><EventID>{}</EventID></System></Event>"
            (host / "security.xml").write_text("<Events>" + event.format(1) + event.format(1102) + "</Events>")
            index = scene / "Label_Index.json"
            index.write_text(json.dumps({
                "second": {"filepath": "data/host/security.xml", "linenumber": 2},
                "shell": {"filepath": "data/host/history.bash_history", "linenumber": 1},
                "first": {"filepath": "data/host/security.xml", "linenumber": 1},
            }))
            records = dict(load_indexed_records(index, scene / "data"))
            self.assertEqual("echo one\necho two", records["shell"]["raw_text"])
            store = Evidence(tmp)
            try:
                store.ingest(records.items())
                self.assertEqual("second", store.physical_id(store.search("1102")[0]["ref"]))
            finally:
                store.close()

    def test_encoded_health_query_only_yields_weak_hint(self):
        script = "Test-NetConnection localhost -Port 1234"
        encoded = base64.b64encode(script.encode("utf-16le")).decode()
        record = {"_source_path": "data/test/ecar.json", "object": "PROCESS", "action": "CREATE",
                  "properties": {"command_line": "powershell -EncodedCommand " + encoded}}
        text, parent, eid, source, *_ = normalize(record)
        self.assertLess(max(score for score, _ in classify(text, parent, eid, source).values()), 7)

    def test_certificate_pivot_keeps_uid_case_in_either_order(self):
        events = [
            ("other", {"_source_path": "data/probe/conn.json", "ts": 70, "uid": "Ca"}),
            ("connection", {"_source_path": "data/probe/conn.json", "ts": 70, "uid": "CA"}),
            ("tls", {"_source_path": "data/probe/ssl.json", "ts": 71, "uid": "CA",
                     "cert_chain_fuids": ["FX"]}),
            ("certificate", {"_source_path": "data/probe/x509.json", "ts": 71, "id": "FX",
                             "certificate.subject": "CN=8.8.8.8", "certificate.issuer": "CN=8.8.8.8"}),
        ]
        for ordered in (events, reversed(events)):
            with tempfile.TemporaryDirectory() as tmp:
                store = Evidence(tmp)
                try:
                    store.ingest(ordered)
                    cert = store.search("self-issued")[0]
                    tls = next(r for r in store.neighbors(cert["ref"]) if r["via"] == "fuid")
                    precise = [store.physical_id(r["ref"]) for r in store.neighbors(tls["ref"]) if r["via"] == "uid"]
                    self.assertEqual(["connection"], precise)
                finally:
                    store.close()

    def test_unseen_parent_child_without_signature_is_recalled(self):
        for prefix in ("cedar", "orion"):
            events = []
            for n in range(30):
                parent = "scheduler" if n else "viewer"
                record = {"_source_path": f"data/{prefix}/ecar.json", "object": "PROCESS", "action": "CREATE",
                          "properties": {"image_path": f"/apps/{prefix}-worker",
                                         "parent_image_path": f"/apps/{prefix}-{parent}"}}
                events.append((f"{prefix}-{n}", record))
            with tempfile.TemporaryDirectory() as tmp:
                store = Evidence(tmp)
                try:
                    store.ingest(reversed(events))
                    leads = [r for r in store.shortlist() if r["recalled_by"] == "unusual parent for this child"]
                    self.assertEqual([f"{prefix}-0"], [store.physical_id(r["ref"]) for r in leads])
                    self.assertFalse(leads[0]["hints"])
                finally:
                    store.close()

    def test_knowledge_exact_and_empty(self):
        self.assertEqual("T1059.001", knowledge().search("T1059.001")[0]["id"])
        self.assertEqual([], knowledge().search("zzzzzzzz"))
