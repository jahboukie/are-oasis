import pytest
from fake_tsa import FakeTSA, offline_transport

from oasis.anchor import Anchorer
from oasis.tsa import TSAError, build_request, request_timestamp, verify_response


def test_fake_tsa_roundtrip_verifies(tsa):
    digest = bytes(range(32))
    tsq, tsr, info = request_timestamp("http://fake", digest, transport=tsa.transport)
    assert info.tsa_subject == "CN=OASIS Test TSA" and info.hash_alg == "sha256"


@pytest.mark.parametrize("tamper, msg", [
    ("imprint", "imprint"),
    ("nonce", "nonce"),
    ("signature", "signature"),
    ("refuse", "refused"),
])
def test_bad_tsa_responses_rejected(tamper, msg):
    bad = FakeTSA(tamper=tamper)
    with pytest.raises(TSAError, match=msg):
        request_timestamp("http://fake", b"\x11" * 32, transport=bad.transport)


def test_tsa_cert_without_timestamping_eku_rejected():
    bad = FakeTSA(eku=False)
    tsq, nonce = build_request(b"\x22" * 32)
    with pytest.raises(TSAError, match="extended key usage"):
        verify_response(bad.transport("x", tsq, 1), b"\x22" * 32, nonce)


def test_anchor_covers_head_and_is_recorded(rt, agent, tsa):
    rt.memory.remember(agent, "something worth anchoring")
    target = rt.ledger.head()
    res = rt.anchorer.anchor(force=True)
    assert res.ok and res.upto_seq == target.seq and res.head_hash == target.entry_hash
    rec = rt.ledger.tail(1)[0]
    assert rec.action == "audit.anchor" and rec.agent == "oasis" and rec.attrs["upto_seq"] == target.seq
    assert (rt.cfg.anchors_dir / f"{target.seq}.tsr").exists()
    rep = rt.ledger.verify()
    assert rep.ok, rep.errors
    assert rep.last_anchored_seq == target.seq
    # The anchor record itself is not re-anchored in a loop.
    assert rt.anchorer.pending() == 0
    assert rt.anchorer.anchor(force=True).errors == ["nothing to anchor"]


def test_policy_due_by_count(rt, agent):
    rt.cfg.anchor_every_entries = 5
    rt.cfg.anchor_every_seconds = 10**9
    rt.anchorer.anchor(force=True)
    assert not rt.anchorer.due()
    for i in range(5):
        rt.ledger.append(agent.signer, "test.event", payload={"i": i})
    assert rt.anchorer.due()


def test_offline_tsa_queues_and_falls_back(rt, agent, tsa):
    rt.memory.remember(agent, "made while offline")
    offline = Anchorer(rt.ledger, transport=offline_transport)
    res = offline.anchor(force=True)
    assert not res.ok and "unreachable" in res.errors[0]
    assert offline.pending() > 0  # still pending, nothing lost
    assert rt.ledger.verify(check_tsa=False).ok

    calls = []

    def flaky(url, data, timeout):
        calls.append(url)
        if len(calls) == 1:
            raise OSError("primary down")
        return tsa.transport(url, data, timeout)

    rt.cfg.tsa_urls = ["http://primary.test", "http://fallback.test"]
    res = Anchorer(rt.ledger, transport=flaky).anchor(force=True)
    assert res.ok and res.tsa_url == "http://fallback.test"


def test_swapped_tsr_is_detected(rt, agent, tsa):
    rt.memory.remember(agent, "first")
    rt.anchorer.anchor(force=True)
    rt.memory.remember(agent, "second")
    rt.anchorer.anchor(force=True)
    anchors = rt.ledger.anchors()
    from oasis.verify import verify_entries
    from oasis.tsa import imprint_of

    swapped = [dict(anchors[0], tsr=anchors[1]["tsr"]), anchors[1]]
    rep = verify_entries((e.to_dict() for e in rt.ledger.iter_entries()), rt.ledger.payload_record, swapped, imprint_of)
    assert any("different hash" in m for m in rep.errors)


@pytest.mark.network
def test_live_public_tsa(rt, agent):
    """Run with: pytest -m network. Sends one SHA-256 hash to the configured public TSA."""
    from oasis.anchor import Anchorer
    from oasis.config import DEFAULT_TSA_URLS

    rt.cfg.tsa_urls = list(DEFAULT_TSA_URLS)
    rt.memory.remember(agent, "live anchor test")
    res = Anchorer(rt.ledger).anchor(force=True)
    assert res.ok, res.errors
    assert rt.ledger.verify().ok
