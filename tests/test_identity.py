import pytest

from oasis.canonical import canonical
from oasis.identity import IdentityError
from oasis.verify import canonical as verifier_canonical


def test_canonical_is_deterministic_and_matches_verifier():
    a = {"b": [1, 2, {"z": "é", "a": None}], "a": 1.5}
    b = {"a": 1.5, "b": [1, 2, {"a": None, "z": "é"}]}
    assert canonical(a) == canonical(b) == verifier_canonical(a)
    assert canonical(a) == '{"a":1.5,"b":[1,2,{"a":null,"z":"é"}]}'.encode()


@pytest.mark.parametrize("bad", ["ab", "1abc", "has space", "x" * 33, "oasis", "Admin", "claude", "é-name"])
def test_invalid_or_reserved_names_refused(rt, bad):
    with pytest.raises(IdentityError):
        rt.identity.register(bad)


def test_agent_chooses_name_once_and_names_are_case_insensitive_unique(rt):
    rt.identity.register("Wayfinder")
    with pytest.raises(IdentityError):
        rt.identity.register("wayfinder")
    assert [a["name"] for a in rt.identity.list()] == ["Wayfinder"]


def test_enter_registers_and_records_session(rt):
    s = rt.enter("Navigator", model="claude-opus-5-5")
    assert s.agent == "Navigator" and s.session_id.startswith("s-")
    actions = [e.action for e in rt.ledger.tail(10, agent="Navigator")]
    assert actions == ["agent.register", "agent.enter"]


def test_subagent_needs_registered_parent(rt):
    with pytest.raises(IdentityError):
        rt.identity.register("Helper", kind="subagent", parent="Nobody1")
    rt.identity.register("Lead")
    sub = rt.identity.register("Helper", kind="subagent", parent="lead")
    assert sub["parent"] == "Lead"


def test_suspended_agent_cannot_act_and_reinstate_restores(rt):
    s = rt.enter("Rogue")
    rt.identity.suspend("Rogue", reason="human oversight test")
    with pytest.raises(Exception, match="suspended"):
        rt.memory.remember(s, "should not be stored")
    with pytest.raises(IdentityError):
        rt.enter("Rogue")
    rt.identity.reinstate("Rogue", reason="cleared")
    rt.memory.remember(s, "now allowed")
    assert rt.ledger.verify(check_tsa=False).ok


def test_wrong_key_cannot_sign_as_another_agent(rt):
    rt.identity.register("Alice")
    rt.identity.register("Mallory")
    mallory = rt.identity.signer("Mallory")
    mallory.name = "Alice"  # impersonation attempt
    with pytest.raises(Exception, match="does not match"):
        rt.ledger.append(mallory, "memory.remember", payload={"content": "x"})
