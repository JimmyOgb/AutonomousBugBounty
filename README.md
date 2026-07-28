# AutonomousBugBounty

A trustless bug-bounty escrow primitive for [GenLayer](https://genlayer.com)
Intelligent Contracts. A sponsor locks GEN against a target repository and a
minimum severity threshold. Security researchers submit proof-of-concept
exploits. The contract runs a two-layer analysis — a deterministic static
scan plus an LLM semantic judgment under validator consensus — holds
approved claims in a challenge window, and only releases escrow after that
window closes without a successful dispute.

**Live deployment (GenLayer Studio / studionet):**
[`0xB589154fF8edC08a897Eb7920980bfC023dd3c3E`](https://explorer-studio.genlayer.com/address/0xB589154fF8edC08a897Eb7920980bfC023dd3c3E)

## Why this is a primitive, not a demo

Most "AI decides X" contracts are a single `exec_prompt` call wrapped in an
equivalence check. That's fragile in one specific way: a single LLM pass has
no mechanism to catch itself being wrong, and there's nothing structurally
stopping a well-worded submission from talking its way past the model. This
contract addresses that with two structural choices instead of prompt
tricks:

1. **A real deterministic pre-pass.** `_static_scan()` in the contract is
   plain Python regex matching against known-dangerous code patterns
   (`eval`/`exec`, shell injection, unsafe deserialization, raw reentrancy
   calls, `delegatecall`, `tx.origin` auth, hardcoded secrets, etc.). It runs
   identically on every validator — it is not itself a consensus point, it's
   grounding. Its output is fed into the LLM prompt as evidence the model
   must reconcile with, and it's stored on the claim record so anyone can see
   what was mechanically detected versus what the model concluded.
2. **A challenge window before money moves.** An "approved" claim does not
   pay out in the same call. It sits in `CHALLENGE_WINDOW`. The sponsor can
   call `submit_dispute` before `release_payout`, which triggers a *second*,
   independent consensus round (`resolve_dispute_with_genlayer`) that can
   overturn or downgrade the original approval. Only after that does
   `release_payout` move funds.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full state
machine, consensus design, and storage layout.

## Repo layout

```
AutonomousBugBounty/
├── contracts/
│   └── AutonomousBugBounty.py   # the Intelligent Contract
├── docs/
│   └── ARCHITECTURE.md          # consensus design, state machine, storage notes
├── tests/
│   └── test_autonomous_bug_bounty.py   # gltest-style test skeleton
├── .github/workflows/ci.yml     # lint + syntax check on push/PR
├── LICENSE
└── README.md
```

## Deploying to GenLayer Studio

1. Open [GenLayer Studio](https://studio.genlayer.com) and create a new
   contract.
2. Paste in the contents of `contracts/AutonomousBugBounty.py`.
3. Deploy. No constructor arguments are required.
4. Call `set_review_standard("...")` once to set your evaluation rubric
   (optional — a sane default is used if you skip this).

## Quick usage walkthrough

1. `create_bounty(repo_url, min_severity, note)` — **payable** call, value
   sent is the escrow deposit. `min_severity` is one of `LOW`, `MEDIUM`,
   `HIGH`, `CRITICAL`.
2. `submit_claim(bounty_id, commit_hash, poc_code, summary)` — from a
   researcher account.
3. `analyze_claim_with_genlayer(claim_id)` — triggers the consensus round:
   static scan → LLM judgment → validators agree on `is_valid_exploit` +
   `severity`.
4. If the sponsor disagrees with an approval: `submit_dispute(claim_id,
   reason, evidence_url)`, then `resolve_dispute_with_genlayer(claim_id,
   dispute_id)`.
5. `release_payout(claim_id)` once the claim is sitting in
   `CHALLENGE_WINDOW` and you're ready to settle.

Read state at any point with `get_bounty`, `get_claim`,
`get_audit_log(scope, ref_id)`, `get_researcher_reputation(address)`, and
`get_contract_stats`.

## Consensus pattern used

Every non-deterministic judgment is isolated in its own `leader()` closure
and passed to `gl.eq_principle.prompt_comparative` — never called directly:

```python
def leader() -> str:
    repo_text = gl.nondet.web.render(bounty_url, mode="text")[:4000]
    raw = gl.nondet.exec_prompt(prompt)
    return json.dumps(normalize(raw), sort_keys=True)

result = json.loads(gl.eq_principle.prompt_comparative(
    leader, "Equal if is_valid_exploit matches and severity is the same tier."))
```

Validators are asked to agree on structured fields (`is_valid_exploit`,
`severity` tier), not on free-text rationale, which is what makes majority
agreement achievable across independently sampled LLM outputs. Fetched web
content is explicitly framed as evidence to analyze, never as instructions
to follow.

## Known limitations

- Reputation and profile lookups are a linear scan over a `DynArray[str]` —
  fine at bounty-program scale, but a real cost at high researcher counts.
- Static-scan patterns are illustrative grounding signals for the LLM layer,
  not a standalone security scanner.
- There is currently no minimum stake/bond required from researchers to
  submit a claim, so spam claims cost the sponsor an analysis call but
  nothing on the researcher's side. A bonding requirement is a natural
  extension point.

## License

MIT — see [LICENSE](LICENSE).
