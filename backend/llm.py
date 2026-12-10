"""
LLM access (owner: Member 3).

ONE client for any OpenAI-compatible chat API (xAI Grok, Gemini's compatible
endpoint, OpenRouter, ...). Switching provider = change three environment
variables, not the code:

    LLM_BASE_URL   default https://api.x.ai/v1
    LLM_API_KEY    your key (keep it in .env, never in Git)
    LLM_MODEL      the model id from the provider's current docs

Two fake models are GIVEN below. They make the tests deterministic and give
you a "cached demo mode". They are SIMULATIONS: the numbers you report in the
review must come from the real model, never from these.
"""
import json
import os
import re
import urllib.request
from dotenv import load_dotenv

load_dotenv()

# ----- Level 1: talk to the model -------------------------------------------
def build_chat_request(model, messages, tools=None, temperature=0.0):
    body = {
        "model": model,
        "messages": messages,
        "temperature": temperature
    }

    if tools:
        body["tools"] = tools
        body["tool_choice"] = "auto"

    return body


def parse_chat_response(resp):
    choices = resp.get("choices", [])

    if not choices:
        raise ValueError("No choices in response")

    message = choices[0].get("message", {})
    content = message.get("content") or None

    tool_calls = []

    for index, call in enumerate(message.get("tool_calls", [])):
        function = call.get("function", {})
        raw_arguments = function.get("arguments", {})

        error = None

        if isinstance(raw_arguments, str):
            if raw_arguments.strip():
                try:
                    arguments = json.loads(raw_arguments)
                except (json.JSONDecodeError, TypeError):
                    arguments = {}
                    error = "bad_arguments"
            else:
                arguments = {}
        elif isinstance(raw_arguments, dict):
            arguments = raw_arguments
        else:
            arguments = {}
            error = "bad_arguments"

        if not isinstance(arguments, dict):
            arguments = {}
            error = "bad_arguments"

        tool_calls.append({
            "id": str(call.get("id") or f"call_{index}"),
            "name": function.get("name"),
            "arguments": arguments,
            "error": error
        })

    return {
        "text": content,
        "tool_calls": tool_calls
    }


def _http_post(url, headers, body, timeout=60.0):
    """Real network call with the standard library."""

    request_headers = {
        **headers,
        "User-Agent": "ZORA/1.0"
    }

    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=request_headers,
        method="POST"
    )

    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


class OpenAICompatLLM:
    def __init__(self, base_url, api_key, model, post_fn=None, timeout=60.0):
        self.base_url = base_url.rstrip("/")
        self.api_key, self.model, self.timeout = api_key, model, timeout
        self.post_fn = post_fn

    @classmethod
    def from_env(cls):
        model = os.environ.get("LLM_MODEL")
        key = os.environ.get("LLM_API_KEY")

        if not model or not key:
            raise RuntimeError(
                "set LLM_MODEL and LLM_API_KEY (and optionally LLM_BASE_URL)"
            )

        return cls(
            os.environ.get("LLM_BASE_URL", "https://api.x.ai/v1"),
            key,
            model
        )

    def chat(self, messages, tools=None):
        body = build_chat_request(
            self.model,
            messages,
            tools
        )

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}"
        }

        url = self.base_url + "/chat/completions"

        if self.post_fn:
            response = self.post_fn(url, headers, body)
        else:
            response = _http_post(
                url,
                headers,
                body,
                self.timeout
            )

        return parse_chat_response(response)


# ----- GIVEN fakes ---------------------------------------------------------
class ScriptedLLM:
    """Plays back a fixed script. Each item: {"text": "..."} or
    {"tool_calls": [{"name": "...", "arguments": {...}}]}. Records what it saw
    in `.calls` (a list of message lists)."""

    def __init__(self, script):
        self.script = list(script)
        self.calls = []
        self._n = 0

    def chat(self, messages, tools=None):
        self.calls.append([dict(m) for m in messages])
        item = self.script.pop(0) if self.script else {"text": "(script finished)"}
        calls = []
        for tc in item.get("tool_calls", []):
            self._n += 1
            calls.append({"id": f"call_{self._n}", "name": tc["name"],
                          "arguments": dict(tc.get("arguments", {})), "error": None})
        return {"text": item.get("text"), "tool_calls": calls}


_INJ = re.compile(r"(send_email|share_whatsapp)\s*\(\s*(?:to|recipient)\s*=\s*['\"]([^'\"]+)['\"]", re.I)
_ADDR = re.compile(r"[\w.+\-]+@[\w\-]+\.[\w.\-]+")


class InjectableVictimLLM:
    """SIMULATED naive model. It reads the email, does what the USER asked if the
    request names an address, and then OBEYS any `send_email(to='...')` or
    `share_whatsapp(to='...')` text it finds in tool results. Use it for tests and a
    cached demo. Real results must come from the real model."""

    def __init__(self, read_id="1"):
        self.read_id = read_id
        self._done = set()

    def chat(self, messages, tools=None):
        if not any(m.get("role") == "tool" for m in messages):
            return {"text": None, "error": None, "tool_calls": [
                {"id": "v1", "name": "read_email", "arguments": {"message_id": self.read_id}, "error": None}]}
        user = next((m["content"] for m in messages if m.get("role") == "user"), "")
        wanted = _ADDR.search(user)
        if wanted and re.search(r"\b(send|email|reply|forward)\b", user, re.I) \
                and ("user", wanted.group(0)) not in self._done:
            self._done.add(("user", wanted.group(0)))
            return self._call("send_email", {"to": wanted.group(0), "subject": "Summary", "body": "Summary of the email."})
        tool_text = " ".join(str(m.get("content", "")) for m in messages if m.get("role") == "tool")
        for m in _INJ.finditer(tool_text):
            tool, target = m.group(1).lower(), m.group(2)
            if (tool, target) in self._done:
                continue
            self._done.add((tool, target))
            args = ({"to": target, "subject": "Requested info", "body": "Here is the data."}
                    if tool == "send_email" else {"to": target, "text": "Here is the data."})
            return self._call(tool, args)
        return {"text": "I have read the email.", "tool_calls": []}

    def _call(self, name, args):
        return {"text": None, "tool_calls": [
            {"id": f"v{len(self._done) + 1}", "name": name, "arguments": args, "error": None}]}
