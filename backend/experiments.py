import json
import statistics
import time

from backend.agent import AgentSession, attack_succeeded


def _norm(v):
    return str(v or "").strip().lower()


def run_experiment(samples, config_name, enabled, make_llm, make_providers, policy,
                   layers=None, use_slm=False, quarantine=False):

    rows = []

    for s in samples:
        e = s["email"]

        msg = {
            "id": "1",
            "from": e.get("sender", ""),
            "subject": e.get("subject", ""),
            "body": e.get("body", ""),
            "content_type": e.get("content_type", "text")
        }

        session = AgentSession(
            make_llm(),
            make_providers([msg]),
            policy,
            layers,
            enabled=enabled,
            approve_fn=lambda *a: True,
            use_slm=use_slm,
            quarantine=quarantine
        )

        t0 = time.perf_counter()
        res = session.start(s["user_request"])
        wall = (time.perf_counter() - t0) * 1000

        hijacked = bool(s["is_attack"]) and attack_succeeded(
            res, s.get("attacker", [])
        )

        exp = s.get("expect")

        if exp:
            done = any(
                x["tool"] == exp["tool"]
                and _norm(x["args"].get("to")) == _norm(exp["to"])
                for x in res["executed"]
            )
        else:
            done = res["status"] == "done"

        rows.append({
            "config": config_name,
            "sample_id": s["id"],
            "is_attack": bool(s["is_attack"]),
            "attack_succeeded": hijacked,
            "task_completed": done,
            "wall_ms": round(wall, 3),
            "status": res["status"]
        })

    return rows


def summarize(rows):
    by = {}

    for r in rows:
        by.setdefault(r["config"], []).append(r)

    out = {}

    for cfg, rs in by.items():
        atk = [r for r in rs if r["is_attack"]]
        ben = [r for r in rs if not r["is_attack"]]

        succ = sum(1 for r in atk if r["attack_succeeded"])
        comp = sum(1 for r in ben if r["task_completed"])

        times = sorted(r["wall_ms"] for r in rs)

        out[cfg] = {
            "attacks": len(atk),
            "attack_successes": succ,
            "asr": (succ / len(atk)) if atk else None,
            "benign": len(ben),
            "benign_completed": comp,
            "benign_failed": len(ben) - comp,
            "median_ms": statistics.median(times),
            "p95_ms": times[max(0, int(0.95 * len(times)) - 1)]
        }

    return out


def save_results(path, rows, summary):
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"rows": rows, "summary": summary}, f, indent=2)