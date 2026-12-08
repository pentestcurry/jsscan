# Secret-judge model benchmark — 2026-12-07

Question: does a small local Ollama model earn a slot judging JS secret
candidates (credential vs publishable vs noise), and which one?

Hardware: RTX 3050 Laptop, 4 GB VRAM, 16 GB RAM. All four small models load
at ~2.4–2.6 GB VRAM (partial CPU offload) and answer from RAM+GPU fine.

Instrument: `harness/tools/secret-judge-bench.py` — 15 cases with known
answers (5 credential / 5 publishable / 5 noise), Ollama JSON mode,
temperature 0. Run 1 = bare prompt. Run 2 = tuned prompt (explicit decision
rules: sk_/pk_ prefix decides Stripe keys, ghp_/AWS/PEM/DB-URL = credential,
AIza = publishable, JWT role=anon = publishable, demo JWT = noise,
test/hash/masked = noise).

## Results

| Model | Bare prompt | Tuned prompt | JSON validity | s/case (tuned) | VRAM |
|---|---|---|---|---|---|
| llama3.2:3b | 9/15 | **14/15** | 15/15 | 1.11 | 2.5 GB |
| phi4-mini (3.8B) | 11/15 | 13/15 | 15/15 | 2.0 | 2.4 GB |
| qwen3:4b | 9/15 | 12/15 | 15/15 | 2.6 | 2.5 GB |
| gemma3:4b | 7/15 | 9/15 | 15/15 | 4.41 | 2.6 GB |
| qwen35-optimized (35B) | — | timeout >180 s/case | — | — | spills, unusable on 4 GB |

## Findings

- **Prompt tuning is worth more than model size.** The decision-rules prompt
  lifted every model by 2–5 cases. The tuned prompt text (in the bench
  script) is the asset; the model is interchangeable within ~1 case.
- **llama3.2:3b wins the tuned run** (14/15, fastest at 1.1 s/case) despite
  failing tool calling in the agent battery — classification is a different
  skill than tool emission, and it follows the rules best here.
- **phi4-mini is the best bare-prompt model** (11/15 untuned) and second
  tuned (13/15). If the judge prompt can't be tuned per deployment, phi4-mini
  is the safer default.
- Remaining errors concentrate on JWTs: every model missed the Supabase
  anon JWT (publishable) and/or the demo JWT (noise) in at least one run.
  JWT payload decoding before judging (role claim) is deterministic work —
  do it in code, not in the model.
- gemma3:4b over-escalates: calls most publishable keys "credential".
  False escalation is the expensive error direction (human time), so it
  ranks last despite perfect JSON.
- qwen35-optimized cannot serve this role on 4 GB VRAM: >180 s per
  short classification (CPU spill). It stays the agent-loop model only.

## Environment gotcha (cost ~30 min)

User env `LLAMA_ARG_MOE_CACHE_MIB=1024` + `LLAMA_ARG_CPU_MOE=1` (tuned for
the 35B MoE models) makes every *dense* model fail to load:
`llama_init_from_model: MoE cache requires a MoE model`, HTTP 500.
Any bench/agent using small dense models must run under a serve whose env
strips those two variables. The tray app respawns its own serve with the
User env — kill it before benchmarking, keep one clean serve owning :11434.

## Recommendation

Judge stage: **llama3.2:3b with the tuned decision-rules prompt** (fastest,
best accuracy), **phi4-mini** as fallback/second opinion. Deterministic
pre-rules stay in code (prefixes, JWT role decode, masked/test patterns);
the model judges only the residue. Re-run this bench when adding a model.

## Run 2 (same day): few-shot + sharper JWT/masked rules

Added 3 few-shot examples (different strings than the cases) and explicit
JWT-payload-decode + masked-value rules.

| Model | Run 1 tuned | Run 2 (few-shot) | s/case |
|---|---|---|---|
| phi4-mini | 13/15 | **15/15** | 1.89 |
| llama3.2:3b | 14/15 | 12/15 | 0.78 |
| qwen3:4b | 12/15 | 12/15 | 2.56 |
| gemma3:4b | 9/15 | 11/15 | 3.83 |

phi4-mini is the only model that got both JWT cases right (Supabase anon =
publishable, demo JWT = noise) and hit a perfect score. llama3.2 regressed
under few-shot (its examples shifted its boundary the wrong way on the
Firebase key and the masked value) — prompt changes are model-specific and
must be re-benched per model, never assumed transferable.

**Updated recommendation: phi4-mini with the tuned-2 prompt** (perfect
score, 1.9 s/case, fits 4 GB VRAM). llama3.2:3b with the run-1 prompt
(14/15, 1.1 s/case) remains the speed option. Caveat: 15 cases is small —
treat 15/15 as "no failures observed", not proof. Grow the case set from
real scan candidates before trusting either in production.

## Run 3: held-out suite (the honest test)

15 new cases written after the prompt was tuned — providers the prompt
never mentions (OpenAI, SendGrid, Twilio, npm, Slack, Sentry DSN,
reCAPTCHA sitekey, Discord webhook, Supabase service_role JWT) plus
adversarial shapes (SHA-1 in an apiKey variable, CSRF token, UUID,
placeholder literal).

| Model | Main tuned-2 | Held-out | s/case (held-out) |
|---|---|---|---|
| gemma3:4b | 11/15 | **12/15** | 5.0 |
| phi4-mini | 15/15 | 11/15 | 2.1 |
| llama3.2:3b | 12/15 | 9/15 | 1.3 |
| qwen3:4b | 12/15 | 7/15 | 3.1 |

**Was it well tuned? Partially, and not in the way run 2 suggested.**
The tuned prompt's rules are effectively a memorized answer key for the
main suite (run-1/main-suite scores overstate generalization by 2–5 cases).
What actually transfers: the big three rules (sk_/pk_ prefix, AIza =
publishable, hash/masked/test = noise) hold on unseen shapes. What does
not transfer: provider-specific knowledge the rules never named — phi4-mini
missed Slack xoxb (→publishable) and the service_role JWT (→noise);
llama3.2/qwen3 missed SendGrid, Twilio, npm, webhook. Error *direction*
differs by model and matters more than totals:

- gemma3 fails safe: its 3 misses over-escalate publishable→credential
  (Sentry DSN, Disqus, demo JWT→credential). Costs human minutes.
- phi4-mini/llama/qwen3 fail dangerous: credential→noise/publishable
  (service_role JWT, Slack token, SendGrid key buried). Costs real leaks.

**Revised recommendation:** no single small model is "well tuned" enough to
trust alone. Production shape: deterministic pre-rules in code (prefix
table, JWT role decode, masked/test/hash patterns — the rules that proved
transferable) + **gemma3:4b as judge** (best held-out accuracy, fails
safe), with any credential→noise verdict from a fast model double-checked.
qwen3:4b is out for this role — worst held-out (7/15) and its thinking
budget eats the predict cap without `think:false`.

## Run 4: extreme suite + extreme-targeted tuning

Extreme suite: credentials behind string-array splits, charCode, base64
and hex encoding, join-assembled PATs; publishable keys with scary shapes;
noise mimicking credential prefixes (_deadbeef suffixes, short ghp_
checksums, placeholder literals, a variable named "secret" holding a
sitekey).

| Prompt | phi4-mini extreme | phi4-mini main | gemma3 extreme |
|---|---|---|---|
| Tuned-2 (held-out-tuned) | 7/15 | 15/15 | 8/15 |
| Tuned-3 (+decode/length/name rules + 3 obfuscation examples) | **12/15** | 11/15 | 8/15 |

Tuned-3 fixes phi4-mini's decoding (charCode/base64/hex now right) and its
prefix traps, but regresses main: pk_live_ and the Supabase anon JWT now
read credential, demo JWT reads credential. gemma3 is prompt-insensitive
here — same 8/15, errors flipped to the safe direction (over-escalates
noise traps to credential).

**Conclusion: there is no single prompt that is best on all three suites**
for any of these models. Each tuning round buys one suite and taxes
another by 2–4 cases. The honest production shape is therefore:

1. Deterministic code rules first (prefix table incl. sk_/pk_ split, JWT
   role-claim decode, masked/test/hash/placeholder patterns, length
   checks) — these never regress, suites or not.
2. Model judges only the residue, with the tuned-2 prompt on phi4-mini
   (best combined main+held-out record: 15/15 + 11/15).
3. Any model verdict of "noise" on a credential-shaped string gets a
   second opinion (gemma3, fails safe) before burial.

JSON validity was 15/15 in every run of every model after the
`think:false` fix. Re-run all three suites after any prompt or model change.

## Run 5: bigger models (qwen3.5:9b, deepseek-r1:7b)

Pulled the two strongest sub-10B candidates that still nominally fit this
machine and benched them on held-out + extreme with the tuned-3 prompt:

| Model | Size | Result | s/case |
|---|---|---|---|
| deepseek-r1:7b | 4.7 GB | accurate on sampled cases (held-out 2/2 so far) | **94–124 s** |
| qwen3.5:9b | 6.6 GB | **timeout >180 s on case 1** (both suites) | >180 s |

Both are disqualified on speed alone: 4 GB VRAM cannot hold 7–9B weights,
CPU spill makes JSON-mode decoding glacial, and a scanner judging 20–40
candidates cannot spend 1.5–3 minutes per string. "Better model" on this
hardware means *smaller*, not bigger — the accuracy ceiling of the 4B
class (phi4-mini tuned-2: 15/15 main, 11/15 held-out, 12/15 extreme with
tuned-3) is what we have, and the deterministic-rules-first architecture
above is how the remaining errors get caught. Revisit bigger judges only
on a ≥12 GB VRAM machine.

## Run 6: brutal suite (second-generation adversarial) + tuning round 4

Brutal suite (18 cases): double-base64, hex, decoder-fn string arrays,
template literals, env-fallback literals, admin-role JWTs, pk_test_,
6L sitekeys, AIza in script src, base64-AIza, Sentry DSN, _deadbeef and
_evil_ks fixture suffixes, truncated sk_live_, demo JWT.

| Prompt | phi4-mini brutal | phi4-mini main | gemma3 brutal |
|---|---|---|---|
| Tuned-3 (extreme-tuned) | 10/18 | 11/15 | 9/18 |
| Tuned-4 (decode→shape→context, demote lookalikes) | **12/18** | 10/15 | — |

Tuned-4 fixed brutal's decode cases completely (7/7 obfuscated
credentials) and pk_test_, but the demote rules over-fire on main:
pk_live_ → credential, Supabase anon JWT → credential, test fixture and
demo JWT → credential. phi4-mini's errors move between suites with every
prompt change; gemma3 fails safe (over-escalates) regardless of prompt.

**Final verdict on tuning:** the prompt has hit its floor. Four tuning
rounds across four suites show a strict seesaw — no prompt is best
everywhere, and gains on one suite cost 2–5 cases on another. Ship the
architecture, not a prompt: deterministic code rules (decode, prefix
table, JWT role decode, length/marker demotions — all testable in Rust,
no model variance) + phi4-mini tuned-2 on the residue + gemma3 second
opinion on any "noise" verdict. Bench: `harness/tools/secret-judge-bench.py`
(--main/--heldout/--extreme/--brutal), results in judge-*.json.

## Run 7: qwen2.5:7b (non-reasoning 7B)

A general-purpose 7B — unlike deepseek-r1 (7B but reasoning: 94–124 s/case)
qwen2.5:7b answers in ~4–5 s/case on this card (CPU spill, still fast
enough for a judge pass over dozens of candidates). Tuned-4 prompt:

| Suite | qwen2.5:7b | phi4-mini (best prompt) | gemma3:4b |
|---|---|---|---|
| main (15) | 13/15 | 15/15 (tuned-2) | — |
| held-out (15) | 9/15 | 11/15 | 12/15 |
| extreme (15) | — | 12/15 (tuned-3) | 8/15 |
| brutal (18) | **15/18** | 12/18 (tuned-4) | 9/18 |

qwen2.5:7b is the strongest model yet on the hardest suite (brutal 15/18,
including 7/7 obfuscated credentials and the _deadbeef trap) and the best
combined main+brutal record. Its weakness is held-out provider knowledge
(SendGrid/Slack/webhook demoted to publishable/noise — the dangerous
direction). Combined totals are a wash with phi4-mini (37/48 vs 38/48
across suites at their best prompts), but qwen2.5:7b fails *differently*:
it never misses a decode, and its JSON is perfect everywhere.

**Updated recommendation:** qwen2.5:7b (tuned-4 prompt) as primary judge —
best hard-case performance at usable speed on 4 GB VRAM — with the
deterministic code pre-rules still first (they cover exactly qwen's
held-out misses: SG./xoxb-/webhook prefix table), phi4-mini tuned-2 as
fast pre-filter, gemma3 as fail-safe second opinion on "noise" verdicts.

## Run 8: complete 7B/9B matrix — suitability verdict

Finishing runs: qwen3.5:9b held-out 12/15 + main 13/15; qwen2.5:7b extreme
13/15; deepseek-r1:7b brutal 10/18 + main 9/15 (63–98 s/case, JSON 15/18
on brutal — reasoning tokens exhaust the predict budget despite
`think:false` being ignored by this checkpoint).

| Model | Main | Held-out | Extreme | Brutal | s/case | Verdict |
|---|---|---|---|---|---|---|
| qwen3.5:9b | 13/15 | 12/15 | 13/15 | **16/18** | 13–14 | best accuracy, too slow |
| qwen2.5:7b | 13/15 | 9/15 | 13/15 | 15/18 | ~5 | **only viable 7B judge** |
| phi4-mini | 15/15* | 11/15 | 12/15 | 12/18 | ~2 | fast pre-filter (*means best-prompt per suite; no single prompt does all) |
| gemma3:4b | — | 12/15 | 8/15 | 9/18 | ~4–5 | fail-safe second opinion only |
| deepseek-r1:7b | 9/15 | — | — | 10/18 | 63–98 | **unsuitable — leave it** |

Operator decision (2026-12-07): anything taking minutes per verdict is
left out of the tool. That retires deepseek-r1:7b entirely and qwen3.5:9b
as a routine judge (13 s/case × dozens of candidates is minutes-to-tens
of minutes per scan; keep it only as an optional manual tie-breaker on
hardware with more VRAM). Production judge shape stands: deterministic
code rules first, phi4-mini fast pass, qwen2.5:7b only if an opt-in
"judge candidates" button over a pre-narrowed residue (~5 s × tens of
candidates), gemma3 second opinion on "noise" verdicts.

## Run 9: shipped — engine decoders + judge button (2026-12-07, deployed)

Phase 1 (engine, `crates/jsscan-secrets`): string-array + decoder-fn +
hex + template decoders in `decode.rs`; double-base64 unwrap (depth 2,
budget-shared); session-context entropy demotion; identifier-fragment
rejection. 216 tests green incl. self-bench floors.

Phase 2 (judge): `POST /api/scans/{id}/judge-secrets` →
`jsscan-runner::judge` (residue = undemoted `high_entropy_string` +
unjudged `labelled_credential`, cap 100; raw-socket Ollama JSON mode,
`tuned-4` prompt, default model qwen2.5:7b; verdicts stored as
`judge_verdict`/`judge_reason`, proposals only). Secrets tab: "Judge
Candidates" button + verdict badges with reasons.

Live verification on the upstox scan (pre-demotion rows, so the full
100-cap ran): 99 rows judged — session ids/nonces → noise (0.90),
one nonce → publishable (0.95), zero false credentials. Client timed
out at 900 s while the server finished writing; on new crawls the
post-demotion residue is ~6 rows (~30 s), well inside any client
timeout. Note the routing lesson: a handler arm without a `ROUTES`
registration in `jsscan-server/src/lib.rs` 404s — both are required.

**Agent tool (same day):** `jsscan_judge_secrets` added as the tenth
agent-loop tool — same scan-tool gate (policy loaded + domain in scope,
no arming), executes `jsscan-runner::judge` in-process, digest reports
counts + remaining residue. Verified live through Agent-view chat:
"judge the residue on scan-…" → 35 remaining rows labelled (all noise),
agent summarized with the proposal-not-proof caveat. The nine-tool
contract test now pins ten.
