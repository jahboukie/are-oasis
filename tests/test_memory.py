import pytest

from oasis.memory import MemoryError_
from oasis.runtime import Oasis


def test_remember_and_recall_with_sources(rt, agent):
    m = rt.memory.remember(
        agent, "Acme Ltd invoices are payable net 30 days", kind="fact",
        tags=["terms"], sources=[{"uri": "library/documents/pdf/acme-contract.pdf", "locator": "p.4 §7.2"}],
        entities=[{"name": "Acme Ltd", "type": "company"}],
    )
    rt.memory.remember(agent, "The office plant needs water on Mondays", kind="observation")
    res = rt.memory.recall(agent, "payment terms for acme invoices")
    assert res[0]["id"] == m["id"]
    assert res[0]["sources"] == [{"uri": "library/documents/pdf/acme-contract.pdf", "locator": "p.4 §7.2"}]
    assert set(res[0]["score_breakdown"]) == {"lexical", "graph", "recency", "confidence"}


def test_every_memory_has_provenance(rt, agent):
    m = rt.memory.remember(agent, "We chose SQLite for the memory projection", kind="decision")
    assert m["sources"][0]["uri"] == f"oasis-ledger:seq/{m['created_seq']}"
    assert "Tester" in m["sources"][0]["note"]


def test_reads_are_audited(rt, agent):
    rt.memory.remember(agent, "alpha")
    rt.memory.recall(agent, "alpha")
    e = rt.ledger.tail(1)[0]
    assert e.action == "memory.recall" and e.agent == "Tester"
    assert rt.ledger.payload(e)["query"] == "alpha"


def test_validation(rt, agent):
    with pytest.raises(MemoryError_):
        rt.memory.remember(agent, "   ")
    with pytest.raises(MemoryError_):
        rt.memory.remember(agent, "x", kind="gossip")
    with pytest.raises(MemoryError_):
        rt.memory.remember(agent, "x", sources=[{"locator": "p1"}])
    with pytest.raises(MemoryError_):
        rt.memory.remember(agent, "x", confidence=2)


def test_graph_boost_finds_memory_via_entity_and_neighbour(rt, agent):
    a = rt.memory.remember(agent, "Contract renewal is due in March", entities=["Acme Ltd:company"])
    b = rt.memory.remember(agent, "Shipment delayed at port", entities=["Widget Co:company"])
    rt.memory.relate(agent, "Acme Ltd:company", "supplies", "Widget Co:company",
                     sources=["library/documents/pdf/supply-agreement.pdf#p1"])
    res = {r["id"]: r for r in rt.memory.recall(agent, "acme")}
    assert res[a["id"]]["score_breakdown"]["graph"] == pytest.approx(0.6)  # partial name match
    assert res[b["id"]]["score_breakdown"]["graph"] == pytest.approx(0.5)  # 1-hop neighbour
    g = rt.memory.graph(agent, "acme ltd")
    assert g["entity"] == {"name": "Acme Ltd", "type": "company"}
    assert g["relations"][0]["predicate"] == "supplies"
    assert g["relations"][0]["sources"][0]["uri"].endswith("supply-agreement.pdf")


def test_supersede_and_retract_keep_history(rt, agent):
    old = rt.memory.remember(agent, "VAT rate is 19 percent", sources=["tax.pdf#p2"])
    new = rt.memory.supersede(agent, old["id"], "VAT rate is 21 percent", reason="rate changed")
    assert new["supersedes"] == old["id"] and new["sources"][0]["uri"] == "tax.pdf"
    res = rt.memory.recall(agent, "VAT rate")
    assert [r["id"] for r in res] == [new["id"]]
    hist = rt.memory.recall(agent, "VAT rate", include_inactive=True)
    assert {r["id"] for r in hist} == {old["id"], new["id"]}
    rt.memory.retract(agent, new["id"], reason="wrong jurisdiction")
    assert rt.memory.recall(agent, "VAT rate") == []
    with pytest.raises(MemoryError_):
        rt.memory.supersede(agent, old["id"], "x", reason="cannot supersede twice")


def test_filters_by_kind_and_tag(rt, agent):
    rt.memory.remember(agent, "Deploy on Fridays is forbidden", kind="procedure", tags=["ops"])
    rt.memory.remember(agent, "Fridays are busy", kind="observation", tags=["ops"])
    assert [r["kind"] for r in rt.memory.recall(agent, "fridays", kinds=["procedure"])] == ["procedure"]
    assert rt.memory.recall(agent, "fridays", tags=["finance"]) == []


def test_two_runtimes_on_same_home_converge(cfg, tsa):
    a = Oasis(cfg=cfg, transport=tsa.transport)
    b = Oasis(cfg=cfg, transport=tsa.transport)
    sa, sb = a.enter("AgentA"), b.enter("AgentB")
    a.memory.remember(sa, "written by A")
    b.memory.remember(sb, "written by B")
    assert {r["agent"] for r in a.memory.recall(sa, "written")} == {"AgentA", "AgentB"}
    assert a.memory.digest() == b.memory.digest()
    a.close(), b.close()


def test_erasure_removes_content_but_chain_still_verifies(rt, agent):
    m = rt.memory.remember(agent, "Jane Doe's home address is 1 Example Road", entities=["Jane Doe:person"])
    rt.memory.remember(agent, "Unrelated fact about invoices")
    out = rt.memory.erase(m["id"], reason="GDPR Art.17 request #1")
    row = rt.memory.get(agent, m["id"])
    assert row["status"] == "erased" and row["content"] == "[erased]" and row["entities"] == []
    assert rt.memory.recall(agent, "Jane Doe address") == []
    rep = rt.ledger.verify(check_tsa=False)
    assert rep.ok, rep.errors
    assert rep.redacted_payloads == 1
    from oasis.replay import replay

    r = replay(rt.ledger, live=rt.memory, check_tsa=False)
    assert r["ok"] and r["state_matches_ledger"]
    assert r["replay_state_digest"] == out["state_digest"]  # reads after the erase changed nothing
