"""
gltest-style test skeleton for AutonomousBugBounty.

These are written against GenLayer's `gltest` fixtures (the same pattern
used across the other contracts in this account's project history — e.g.
the AI Upgrade Safety Checker's pytest gltest suite). They assume a running
GenLayer Studio / local network with `gltest` installed and configured.

Install:
    pip install gltest --break-system-packages   # if not already available

Run:
    gltest tests/

NOTE: These are scaffolds, not a guarantee of 1:1 API match with your
installed gltest version -- check `gltest --help` / the GenLayer docs for
the exact fixture names/signatures in your environment (client setup,
account funding, and contract deployment helpers do change between gltest
releases) and adjust imports accordingly before relying on these for CI
gating.
"""

import json
import pytest

CONTRACT_PATH = "contracts/AutonomousBugBounty.py"

# Example PoC snippets used across tests. Static-scan-positive on purpose,
# so the deterministic pre-pass has something real to flag.
BENIGN_POC = "def check():\n    return 'no dangerous patterns here'\n"
DANGEROUS_POC = "def exploit(payload):\n    return eval(payload)\n"


@pytest.fixture
def deployed_contract(setup_validators, get_contract_factory):
    """
    Deploys a fresh AutonomousBugBounty instance for each test.
    Adjust to your gltest fixture names if they differ.
    """
    setup_validators()
    factory = get_contract_factory("AutonomousBugBounty")
    contract = factory.deploy(args=[])
    return contract


def test_create_bounty_requires_escrow(deployed_contract):
    """create_bounty must reject a zero-value call."""
    with pytest.raises(Exception):
        deployed_contract.create_bounty(
            args=["https://github.com/example/repo", "HIGH", "no note"],
            value=0,
        )


def test_create_bounty_rejects_invalid_severity(deployed_contract):
    with pytest.raises(Exception):
        deployed_contract.create_bounty(
            args=["https://github.com/example/repo", "NOT_A_SEVERITY", ""],
            value=1_000_000,
        )


def test_full_lifecycle_benign_poc_rejected(deployed_contract):
    """
    A PoC with no static indicators and no corroborating repo evidence
    should be rejected by analyze_claim_with_genlayer, and the escrow
    should remain untouched.
    """
    bounty_id = deployed_contract.create_bounty(
        args=["https://github.com/example/repo", "MEDIUM", "test bounty"],
        value=1_000_000,
    )

    claim_id = deployed_contract.submit_claim(
        args=[str(bounty_id), "abc123", BENIGN_POC, "Nothing to see here"],
    )

    status = deployed_contract.analyze_claim_with_genlayer(args=[str(claim_id)])
    assert status == "REJECTED"

    claim = json.loads(deployed_contract.get_claim(args=[str(claim_id)]))
    assert claim["status"] == "REJECTED"
    assert claim["payoutWei"] == "0"


def test_static_scan_flags_dangerous_pattern(deployed_contract):
    """
    The deterministic static scan should record 'dangerous_eval' on the
    claim record regardless of what the LLM ultimately concludes -- this
    is checkable independent of consensus output.
    """
    bounty_id = deployed_contract.create_bounty(
        args=["https://github.com/example/repo", "LOW", "test bounty"],
        value=1_000_000,
    )
    claim_id = deployed_contract.submit_claim(
        args=[str(bounty_id), "abc123", DANGEROUS_POC, "Uses eval on user input"],
    )
    deployed_contract.analyze_claim_with_genlayer(args=[str(claim_id)])

    claim = json.loads(deployed_contract.get_claim(args=[str(claim_id)]))
    assert "dangerous_eval" in claim["staticIndicators"]


def test_dispute_blocks_payout_until_resolved(deployed_contract):
    """
    An approved claim must not be payable while a dispute is open, and
    release_payout should only succeed once the claim is back in
    CHALLENGE_WINDOW.
    """
    bounty_id = deployed_contract.create_bounty(
        args=["https://github.com/example/repo", "LOW", "test bounty"],
        value=10_000_000,
    )
    claim_id = deployed_contract.submit_claim(
        args=[str(bounty_id), "abc123", DANGEROUS_POC, "Real-looking exploit"],
    )
    deployed_contract.analyze_claim_with_genlayer(args=[str(claim_id)])

    claim = json.loads(deployed_contract.get_claim(args=[str(claim_id)]))
    if claim["status"] != "CHALLENGE_WINDOW":
        pytest.skip("Claim was not approved by the LLM judgment in this run; "
                    "non-deterministic outcome, not a contract bug.")

    dispute_id = deployed_contract.submit_dispute(
        args=[str(claim_id), "This PoC doesn't actually reproduce", "https://example.com/rebuttal"],
    )

    with pytest.raises(Exception):
        deployed_contract.release_payout(args=[str(claim_id)])

    deployed_contract.resolve_dispute_with_genlayer(args=[str(claim_id), str(dispute_id)])

    claim_after = json.loads(deployed_contract.get_claim(args=[str(claim_id)]))
    assert claim_after["status"] in ("CHALLENGE_WINDOW", "REJECTED")


def test_close_bounty_returns_remaining_escrow(deployed_contract):
    bounty_id = deployed_contract.create_bounty(
        args=["https://github.com/example/repo", "LOW", "test bounty"],
        value=5_000_000,
    )
    deployed_contract.close_bounty(args=[str(bounty_id)])

    bounty = json.loads(deployed_contract.get_bounty(args=[str(bounty_id)]))
    assert bounty["status"] == "CLOSED"
    assert bounty["escrowWei"] == "0"


def test_contract_stats_view(deployed_contract):
    stats = json.loads(deployed_contract.get_contract_stats())
    assert "bounties" in stats
    assert "claims" in stats
    assert stats["bounties"] == 0
