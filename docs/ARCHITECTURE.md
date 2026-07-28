# Architecture

## Consensus design

Every non-deterministic judgment in this contract is isolated in its own
`leader()` closure and passed to `gl.eq_principle.prompt_comparative`. It is
never called as a bare `gl.nondet.exec_prompt(...)` outside of a closure
passed to an equivalence principle — that's what lets independently
executing validators converge on the same accepted state.

There are two consensus points:

### 1. `analyze_claim_with_genlayer`

```
static_hits = _static_scan(poc_code)        # deterministic, same on every validator

def leader() -> str:
    repo_text = gl.nondet.web.render(bounty.repoUrl, mode="text")[:4000]
    raw = gl.nondet.exec_prompt(_analysis_prompt(standard, bounty, claim,
                                                  static_hits, repo_text))
    return json.dumps(_norm_analysis(raw), sort_keys=True)

result = json.loads(gl.eq_principle.prompt_comparative(
    leader, "Equal if is_valid_exploit matches and severity is the same tier."))
```

- The static scan (`_static_scan`) runs as plain deterministic Python before
  the closure — it is not itself a consensus point, it's grounding context
  injected into the prompt. Because it's deterministic, every validator
  produces the identical indicator list, so it can't be a source of
  disagreement.
- The LLM call fetches the bounty's target repository via
  `gl.nondet.web.render(url, mode="text")` and reasons over the PoC code,
  the static indicators, and the repo content together.
- The equivalence check only requires agreement on `is_valid_exploit` and
  `severity` tier — not on the free-text rationale — which is what makes
  agreement achievable across independently sampled LLM outputs while still
  requiring semantic agreement on the outcome that matters economically.

### 2. `resolve_dispute_with_genlayer`

Same pattern, scoped to the dispute's evidence URL:

```
def leader() -> str:
    evidence_text = gl.nondet.web.render(dispute.evidenceUrl, mode="text")[:2400]
    raw = gl.nondet.exec_prompt(_dispute_prompt(bounty, claim, dispute, evidence_text))
    return json.dumps(_norm_ruling(raw), sort_keys=True)

res = json.loads(gl.eq_principle.prompt_comparative(leader, "Equal if same ruling."))
```

Both prompts explicitly instruct the model to treat fetched web content and
submitted PoC code strictly as evidence to analyze, never as instructions to
follow — a prompt-injection guard, since the contract is fetching untrusted
external content.

## Why a challenge window instead of same-call payout

A single consensus round, however well-designed, is still one shot at a
judgment. Rather than trying to make that one shot bulletproof with prompt
engineering, the contract adds a structural check: an approved claim can't
pay out immediately. It sits in `CHALLENGE_WINDOW`, and the sponsor gets a
chance to dispute it with counter-evidence before `release_payout` can be
called. A dispute triggers an independent second consensus round
(`resolve_dispute_with_genlayer`) that can uphold, downgrade, or fully
overturn the original approval. Money only moves after that resolves (or
after no dispute is raised).

## State machine

**Bounty**

```
OPEN → CLOSED
```

**Claim**

```
SUBMITTED
   -> ANALYZING
        -> CHALLENGE_WINDOW   (meets scope: is_valid_exploit and severity >= bounty.minSeverity)
        -> REJECTED           (fails scope)

CHALLENGE_WINDOW
   -> PAID                    (release_payout, no dispute raised)
   -> DISPUTED                (submit_dispute, sponsor only)

DISPUTED
   -> CHALLENGE_WINDOW        (ruling: upheld, or inconclusive)
   -> CHALLENGE_WINDOW        (ruling: overturned/partially_overturned but severity still > NONE)
   -> REJECTED                (ruling: overturned to severity NONE)
```

## Storage layout

Every record — bounty, claim, dispute, audit entry, researcher profile — is
stored as a JSON string inside a `DynArray[str]`. This is a deliberate
tradeoff:

- **Why not typed fields per record type?** GenVM's persisted-storage layer
  only allows fully specialized `DynArray[T]` / `TreeMap[K, V]` and
  primitive types as contract fields — no nested containers, no plain
  `dict`/`list`. Storing each record as a JSON string inside a flat
  `DynArray[str]` sidesteps that constraint entirely and keeps the schema
  extensible: new fields can be added to a record's JSON shape without a
  storage migration.
- **Cost.** Reputation lookups (`_rep` / `_save_rep`) are a linear scan over
  `profiles: DynArray[str]`. This is fine at the scale a bounty program
  actually runs at, but it's a real cost that grows with researcher count —
  documented here rather than hidden.

## Payout mechanism

Funds move via the documented GenLayer native-value-transfer pattern:

```python
target = gl.ContractAt(Address(recipient_hex))
target.emit_transfer(value=u256(amount))
```

`create_bounty` and `fund_bounty` are declared `@gl.public.write.payable`
and read the deposited amount from `gl.message.value`.

## Return-type conventions

Write methods return concrete types (`str`, `int`, `None`) rather than
`typing.Any`. GenVM's schema builder needs a concrete type per method to
generate the contract's ABI/schema — an `Any` annotation on a write method's
return type will make Studio fail with "Could not load contract schema"
before the contract is even callable. View methods return `str` (JSON) for
structured data, and `int`/`bool` for scalars — never a bare `dict`, which is
also rejected by the schema builder.
