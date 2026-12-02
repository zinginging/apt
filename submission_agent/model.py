"""OpenAI-compatible contest gateway, with a run-wide cost and time ledger."""
import json
import os
import sys
import time
from urllib import error, parse, request

# Yuan per million tokens, input and output. Prefer the documented low-cost models.
PRICES = {"glm-5.3-flash": (.8, 2.8, "low"), "hy4-flash": (.5, 2, "low"),
          "deepseek-v4.1-flash": (2, 8, "none"), "hy4": (6, 18, "none"),
          "glm-5.3": (8, 28, "low")}


class ModelError(RuntimeError):
    pass


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Gateway:
    def __init__(self, url, key, model):
        parsed = parse.urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.query or parsed.fragment:
            raise ModelError("Invalid model gateway URL")
        self.url = url.rstrip("/") + "/chat/completions"
        self.key = key
        self.model = model
        self.input_rate, self.output_rate, self.effort = PRICES[model]
        self.opener = request.build_opener(NoRedirect())
        self.spent = 0.
        self.calls = 0
        self.deadline = time.monotonic() + 3480
        self.native = True
        self.last_message = None

    @classmethod
    def configured(cls):
        try:
            models = json.loads(os.environ.get("OPENAI_MODEL", "[]"))
        except ValueError:
            raise ModelError("OPENAI_MODEL must be a JSON model list") from None
        if isinstance(models, str):
            models = [models]
        name = next((m for m in PRICES if isinstance(models, list) and m in models), None)
        url, key = os.environ.get("OPENAI_BASE_URL"), os.environ.get("OPENAI_API_KEY")
        if not url or not key or not name:
            raise ModelError("Set OPENAI_BASE_URL, OPENAI_API_KEY and a supported priced OPENAI_MODEL")
        return cls(url, key, name)

    def begin_scene(self, remaining):
        self.ceiling = self.spent + (3.0 - self.spent) / remaining
        self.scene_end = min(self.deadline, time.monotonic() + (self.deadline - time.monotonic()) / remaining)

    def chat(self, messages, tools, force, output):
        # Restart the transport in a one-message JSON tool protocol if native tools
        # are explicitly rejected. The same dispatcher and argument checks apply.
        for attempt in range(3):
            payload = dict(model=self.model, messages=messages, max_tokens=output,
                           reasoning_effort=self.effort)
            if self.native:
                payload["tools"] = tools
                payload["tool_choice"] = {"type":"function", "function":{"name":force}} if force else "auto"
            else:
                guide = "Return one JSON object with name and arguments. Available tools: " + compact(tools)
                if force:
                    guide += " Required tool: " + force
                history = []
                for message in messages:
                    if message.get("tool_calls"):
                        call = message["tool_calls"][0]["function"]
                        history.append({"role":"assistant","content":compact(call)})
                    elif message["role"] == "tool":
                        history.append({"role":"user","content":message["content"]})
                    else:
                        history.append(message)
                payload["messages"] = [*history, {"role":"user","content":guide}]
            data = compact(payload).encode()
            reserved = ((len(data) + 512) * self.input_rate + output * self.output_rate) / 1e6
            timeout = min(45., self.scene_end - time.monotonic())
            if timeout < 1 or self.spent + reserved > self.ceiling:
                raise ModelError("Model time or token budget exhausted for this scene")
            self.spent += reserved
            self.calls += 1
            req = request.Request(self.url, data=data, headers={"Authorization":"Bearer " + self.key,
                                                                 "Content-Type":"application/json"})
            try:
                with self.opener.open(req, timeout=timeout) as response:
                    raw = response.read(2_000_000)
                packet = json.loads(raw)
            except error.HTTPError as exc:
                reason = exc.read(1500).decode(errors="replace").lower()
                if exc.code in (400, 422) and self.native and "tool" in reason:
                    self.native = False
                    continue
                if exc.code in (429, 502, 503, 504) and attempt == 0:
                    time.sleep(.5)
                    continue
                raise ModelError(f"Model gateway HTTP {exc.code}") from None
            except (OSError, ValueError) as exc:
                if attempt == 0:
                    continue
                raise ModelError("Model transport or response decoding failed") from exc
            usage = packet.get("usage") or {}
            prompt, answer = usage.get("prompt_tokens"), usage.get("completion_tokens")
            if type(prompt) is int and type(answer) is int and prompt >= 0 and answer >= 0:
                self.spent += (prompt*self.input_rate + answer*self.output_rate)/1e6 - reserved
            print(f"[model] model={self.model} call={self.calls} prompt={prompt} output={answer} "
                  f"run_cost_cny={self.spent:.5f}", file=sys.stderr)
            try:
                msg = packet["choices"][0]["message"]
                self.last_message = None
                if self.native and msg.get("tool_calls"):
                    calls = msg["tool_calls"]
                    if len(calls) != 1:
                        raise ValueError("Expected one tool call")
                    if not isinstance(calls[0].get("id"), str):
                        raise ValueError("Missing tool call ID")
                    self.last_message = {k:msg[k] for k in ("role","content","tool_calls","reasoning_content") if k in msg}
                    op = calls[0]["function"]
                    return op["name"], json.loads(op["arguments"])
                content = (msg.get("content") or "").strip()
                if content.startswith("```"):
                    content = content.split("\n", 1)[1].rsplit("```", 1)[0]
                op = json.loads(content)
                return op["name"], op["arguments"]
            except (KeyError, IndexError, ValueError, TypeError, AttributeError):
                raise InvalidDecision("Return exactly one tool call with JSON arguments") from None
        raise ModelError("Model request retries exhausted")

    def observation(self, name, args, report):
        if self.last_message:
            call = self.last_message["tool_calls"][0]
            return [self.last_message, {"role":"tool", "tool_call_id":call["id"], "content":compact(report)}]
        return [{"role":"assistant","content":compact({"name":name,"arguments":args})},
                {"role":"user","content":compact({"tool_result":report})}]


class InvalidDecision(ValueError):
    pass


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
