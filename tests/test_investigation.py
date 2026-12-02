"""Protocol checks use a scripted HTTP peer; no model accuracy is inferred here."""
import json
import os
import random
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from submission_agent.investigation import analyze_records
from submission_agent.model import Gateway, ModelError
from submission_agent.runner import _run_multi_scenario


@contextmanager
def peer(handler):
    class Endpoint(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert self.path == "/v1/chat/completions"
            status, data = handler(body)
            self.send_response(status)
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

    server = ThreadingHTTPServer(("127.0.0.1", 0), Endpoint)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/v1"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def action(name, args, native):
    if native:
        msg = {"role":"assistant","content":None,"tool_calls":[{"id":"req1","type":"function",
               "function":{"name":name,"arguments":json.dumps(args)}}]}
    else:
        msg = {"role":"assistant","content":json.dumps({"name":name,"arguments":args})}
    return 200, {"choices":[{"message":msg}],"usage":{"prompt_tokens":400,"completion_tokens":100}}


class AgentTests(unittest.TestCase):
    def run_protocol(self, seed, native, benign=False):
        rng = random.Random(seed)
        host = f"host-{rng.randrange(1000000)}"
        secret_ref = f"physical-{rng.randrange(10000000)}"
        events = [(f"normal-{i}", {"_source_path":f"data/{host}/custom.log",
                                    "raw_text":f"inventory entry for component {chr(65+i)} longer routine entry"})
                  for i in range(32)]
        events.extend([(secret_ref, {"_source_path":f"data/{host}/custom.log","raw_text":"canary changed"}),
                       ("audit", {"_source_path":f"data/{host}/security.xml",
                                  "raw_text":"<Event><System><EventID>1102</EventID></System></Event>"})])
        rng.shuffle(events)
        calls = []
        def handler(body):
            calls.append(body)
            if not native and body.get("tools"):
                return 400, {"error":"tools unsupported"}
            self.assertEqual("low", body["reasoning_effort"])
            first = json.loads(body["messages"][1]["content"])["scene_candidates"]
            if len([r for r in calls if bool(r.get("tools")) == native]) == 1:
                self.assertFalse(any("canary" in r["observed"] for r in first))
                return action("investigate", {"focus":[first[0]["ref"]], "search":"canary",
                                              "knowledge_query":"T1059.001"}, native)
            if native:
                result = json.loads(next(m["content"] for m in body["messages"] if m["role"] == "tool"))
                self.assertEqual("req1", next(m["tool_call_id"] for m in body["messages"] if m["role"] == "tool"))
            else:
                result = next(json.loads(m["content"])["tool_result"] for m in body["messages"]
                              if m["role"]=="user" and m["content"].startswith('{"tool_result":'))
            self.assertEqual("T1059.001", result["knowledge"][0]["id"])
            ref = result["matches"][0]["ref"]
            if len(calls) == 2 and native:
                return action("submit_findings", {"physical_refs":[99999], "tactics":{}}, native)
            return action("submit_findings", {"physical_refs":[] if benign else [ref],
                                              "tactics":{} if benign else {"TA0002":[ref]}}, native)
        with peer(handler) as url:
            gateway = Gateway(url, "test", "glm-5.3-flash")
            gateway.begin_scene(21)
            result = analyze_records(events, gateway)
        self.assertEqual([] if benign else [secret_ref], result["physical_id_set"])
        self.assertEqual({} if benign else {"TA0002":[secret_ref]}, result["ta_physical_ids"])
        self.assertGreaterEqual(gateway.calls, 2)

    def test_grounded_decision_on_renamed_and_reordered_scenes(self):
        self.run_protocol(15, True)
        self.run_protocol(503, True)

    def test_model_can_reject_all_rule_hits(self):
        self.run_protocol(73, True, benign=True)

    def test_json_tool_transport(self):
        self.run_protocol(175, False)

    def test_budget_prevents_request(self):
        with peer(lambda _: self.fail("unexpected HTTP request")) as url:
            gateway = Gateway(url, "test", "glm-5.3")
            gateway.spent = 2.9999
            gateway.begin_scene(21)
            with self.assertRaises(ModelError):
                gateway.chat([], [], None, 800)

    def test_missing_model_does_not_publish_rule_answer(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            root = Path(tmp)
            dest = root / "scenario"
            dest.mkdir()
            (dest/"predict.json").write_text("{}")
            with self.assertRaises(ModelError):
                _run_multi_scenario(root, [("scenario",root/"absent",dest)])
            self.assertFalse((dest/"predict.json").exists())
            self.assertFalse((root/"done.txt").exists())
