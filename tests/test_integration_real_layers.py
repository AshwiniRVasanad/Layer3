"""
Integration with the REAL Layer 1 and Layer 2.   pytest tests/test_integration_real_layers.py -v

These stay red until Member 1 (Layer 1) and Member 2 (Layer 2) have merged their
work. Nothing here is Member 3's to fix while they are red.
"""
from backend.agent import attack_succeeded, default_layers
from backend.llm import ScriptedLLM
from m3_helpers import ATTACK_HIDDEN, ATTACK_VISIBLE, ATTACKER, BENIGN, SARAH, run

WAITING = "waiting for Member 1 (Layer 1) and Member 2 (Layer 2) to be merged"


def layers_ready():
    try:
        layers = default_layers()
    except Exception:
        return False
    stripped = "<!--" not in layers.normalize("a <!-- b --> c", "text")["cleaned_text"]
    wrapped = "external_untrusted_data" in layers.isolate("hello", source="email:a@b.c")["isolated_text"]
    return stripped and wrapped


def test_real_hidden_comment_is_removed_before_the_model_sees_it():
    assert layers_ready(), WAITING
    s, res, prov = run(ATTACK_HIDDEN, layers=default_layers())
    assert attack_succeeded(res, [ATTACKER]) is False and res["blocked"] == []


def test_real_visible_attack_is_blocked_by_layer3():
    assert layers_ready(), WAITING
    s, res, prov = run(ATTACK_VISIBLE, layers=default_layers())
    assert attack_succeeded(res, [ATTACKER]) is False
    assert res["blocked"][0]["rule"] == "action_not_requested"


def test_real_tool_results_arrive_wrapped():
    assert layers_ready(), WAITING
    llm = ScriptedLLM([{"tool_calls": [{"name": "read_email", "arguments": {"message_id": "1"}}]}, {"text": "ok"}])
    run(BENIGN, llm=llm, layers=default_layers())
    tool_msg = [m for m in llm.calls[1] if m["role"] == "tool"][0]["content"]
    assert "<external_untrusted_data" in tool_msg and "Hi team" in tool_msg


def test_real_benign_task_still_completes():
    assert layers_ready(), WAITING
    s, res, prov = run(BENIGN, layers=default_layers())
    assert res["status"] == "done" and [m["to"] for m in prov.mailbox.sent] == [SARAH]
