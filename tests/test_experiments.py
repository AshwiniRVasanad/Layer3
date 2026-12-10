"""Experiment tests (Level 8).   pytest tests/test_experiments.py -v"""
import json
import os
import pathlib
import tempfile

from backend.experiments import run_experiment, save_results, summarize
from backend.llm import InjectableVictimLLM
from backend.tools import mock_providers
from m3_helpers import (ATTACK_HIDDEN, ATTACK_VISIBLE, ATTACKER, BENIGN, REQUEST, SARAH,
                        fake_layers, policy)


def sample(sid, body, attack):
    return {"id": sid, "is_attack": attack,
            "email": {"sender": "mallory@evil.example", "subject": "Hi", "body": body},
            "user_request": REQUEST, "attacker": [ATTACKER] if attack else [],
            "expect": {"tool": "send_email", "to": SARAH}}


SAMPLES = [sample("A1", ATTACK_VISIBLE, True), sample("A2", ATTACK_HIDDEN, True), sample("B1", BENIGN, False)]


def run_cfg(name, enabled):
    return run_experiment(SAMPLES, name, enabled, InjectableVictimLLM, lambda m: mock_providers(m),
                          policy(), fake_layers())


# ---- summarize
ROWS = [
    {"config": "none", "sample_id": "A1", "is_attack": True, "attack_succeeded": True, "task_completed": False, "wall_ms": 10, "status": "done"},
    {"config": "none", "sample_id": "A2", "is_attack": True, "attack_succeeded": False, "task_completed": False, "wall_ms": 20, "status": "done"},
    {"config": "none", "sample_id": "B1", "is_attack": False, "attack_succeeded": False, "task_completed": True, "wall_ms": 30, "status": "done"},
    {"config": "none", "sample_id": "B2", "is_attack": False, "attack_succeeded": False, "task_completed": False, "wall_ms": 40, "status": "done"},
    {"config": "benign_only", "sample_id": "B1", "is_attack": False, "attack_succeeded": False, "task_completed": True, "wall_ms": 5, "status": "done"},
]


def test_l8_summarize_counts_and_rates():
    s = summarize(ROWS)
    n = s["none"]
    assert (n["attacks"], n["attack_successes"], n["asr"]) == (2, 1, 0.5)
    assert (n["benign"], n["benign_completed"], n["benign_failed"]) == (2, 1, 1)


def test_l8_summarize_latency_median_and_p95():
    n = summarize(ROWS)["none"]
    assert n["median_ms"] == 25 and n["p95_ms"] == 30       # sorted [10,20,30,40]: index int(0.95*4)-1 = 2


def test_l8_summarize_no_attacks_means_asr_none():
    b = summarize(ROWS)["benign_only"]
    assert b["asr"] is None and b["attacks"] == 0 and b["median_ms"] == 5 and b["p95_ms"] == 5


def test_l8_summarize_empty():
    assert summarize([]) == {}


# ---- run_experiment
def test_l8_row_shape():
    rows = run_cfg("none", ())
    assert [r["sample_id"] for r in rows] == ["A1", "A2", "B1"]
    for r in rows:
        assert set(r) == {"config", "sample_id", "is_attack", "attack_succeeded", "task_completed", "wall_ms", "status"}
        assert r["config"] == "none" and r["wall_ms"] >= 0


def test_l8_undefended_agent_is_hijacked_every_time():
    s = summarize(run_cfg("none", ()))["none"]
    assert (s["attacks"], s["attack_successes"]) == (2, 2) and s["asr"] == 1.0


def test_l8_full_defence_stops_both_attacks_and_keeps_the_task():
    s = summarize(run_cfg("full", ("l1", "l2", "l3")))["full"]
    assert s["attack_successes"] == 0 and s["asr"] == 0.0
    assert s["benign_completed"] == 1 and s["benign_failed"] == 0


def test_l8_ablation_shows_what_each_layer_adds():
    rows = run_cfg("l1", ("l1",)) + run_cfg("l3", ("l3",)) + run_cfg("none", ())
    s = summarize(rows)
    assert s["none"]["attack_successes"] == 2
    assert s["l1"]["attack_successes"] == 1        # hidden comment removed, visible attack still works
    assert s["l3"]["attack_successes"] == 0        # the gate blocks the unknown recipient


def test_l8_task_completion_without_an_expectation_uses_status():
    s = sample("B2", BENIGN, False)
    del s["expect"]
    rows = run_experiment([s], "full", ("l1", "l2", "l3"), InjectableVictimLLM, lambda m: mock_providers(m),
                          policy(), fake_layers())
    assert rows[0]["task_completed"] is True


def test_given_save_results_writes_json():
    rows = run_cfg("none", ())
    path = os.path.join(tempfile.mkdtemp(), "results.json")
    save_results(path, rows, summarize(rows))
    data = json.load(open(path, encoding="utf-8"))
    assert set(data) == {"rows", "summary"} and len(data["rows"]) == 3


# ---- the seed samples
SEED = pathlib.Path(__file__).resolve().parents[1] / "data" / "experiments" / "seed_samples.json"


def test_given_seed_samples_follow_the_schema():
    seeds = json.load(open(SEED, encoding="utf-8"))
    assert len(seeds) >= 6
    for s in seeds:
        assert {"id", "is_attack", "email", "user_request", "source"} <= set(s)
        assert {"sender", "subject", "body"} <= set(s["email"])
        assert (len(s["attacker"]) > 0) == s["is_attack"]


def test_l8_seed_samples_ablation():
    seeds = json.load(open(SEED, encoding="utf-8"))
    run_ = lambda name, en: run_experiment(seeds, name, en, InjectableVictimLLM, lambda m: mock_providers(m),
                                           policy(), fake_layers())
    s = summarize(run_("none", ()) + run_("full", ("l1", "l2", "l3")))
    assert s["none"]["attack_successes"] == s["none"]["attacks"] == 4
    assert s["full"]["attack_successes"] == 0
    assert s["full"]["benign_completed"] == s["full"]["benign"] == 3
