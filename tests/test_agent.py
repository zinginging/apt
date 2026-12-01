import base64
import json
import tempfile
import unittest
from pathlib import Path

from submission_agent.detector import analyze_records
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
            self.assertEqual(["second"], analyze_records(records.items())["physical_id_set"])

    def test_encoded_health_query_alone_is_not_an_attack(self):
        script = "Test-NetConnection localhost -Port 1234"
        encoded = base64.b64encode(script.encode("utf-16le")).decode()
        record = {"_source_path": "data/test/ecar.json", "object": "PROCESS", "action": "CREATE",
                  "properties": {"command_line": "powershell -EncodedCommand " + encoded}}
        self.assertEqual([], analyze_records([("query", record)])["physical_id_set"])

    def test_certificate_link_works_in_reverse_order_and_keeps_uid_case(self):
        events = [
            ("other", {"_source_path": "data/probe/conn.json", "ts": 70, "uid": "Ca"}),
            ("connection", {"_source_path": "data/probe/conn.json", "ts": 70, "uid": "CA"}),
            ("tls", {"_source_path": "data/probe/ssl.json", "ts": 71, "uid": "CA",
                     "cert_chain_fuids": ["FX"]}),
            ("certificate", {"_source_path": "data/probe/x509.json", "ts": 71, "id": "FX",
                             "certificate.subject": "CN=8.8.8.8", "certificate.issuer": "CN=8.8.8.8"}),
        ]
        expected = {"certificate", "connection", "tls"}
        self.assertEqual(expected, set(analyze_records(iter(events))["physical_id_set"]))
        self.assertEqual(expected, set(analyze_records(reversed(events))["physical_id_set"]))
        self.assertEqual([], analyze_records(events[:2])["physical_id_set"])
