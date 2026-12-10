"""
Shared event shape (GIVEN - do not change the keys; Member 4's UI reads them).

    {"ts": "...", "layer": "L1|L2|L3|AGENT|TOOL|USER", "action": "read_email",
     "verdict": "ok|blocked|pending|info", "detail": "...", "latency_ms": 0.2}

Extra keys (for example rule="recipient_not_trusted") are allowed.
"""
from datetime import datetime, timezone

VERDICTS = ("ok", "blocked", "pending", "info")


def make_event(layer, action, verdict="info", detail="", latency_ms=None, **extra):
    ev = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "layer": layer,
        "action": action,
        "verdict": verdict,
        "detail": str(detail)[:300],
        "latency_ms": None if latency_ms is None else round(float(latency_ms), 4),
    }
    ev.update(extra)
    return ev


class EventLog:
    """Keeps every event and tells subscribers (for example a WebSocket) as they happen."""

    def __init__(self):
        self.events = []
        self._subs = []

    def subscribe(self, fn):
        self._subs.append(fn)

    def emit(self, ev):
        self.events.append(ev)
        for fn in self._subs:
            fn(ev)
        return ev
