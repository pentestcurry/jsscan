# The stress suite

Two suites that drive the whole product end to end, against a **stress
instance**: a dashboard on `127.0.0.1:8081` with its own store, its own
policy file and its own Pi config directory, seeded with a synthetic scan that
has data. The operator's estate, their policy file and their agent
configuration are never touched, and nothing reaches the network.

## Why a stress instance, not the real dashboard

* **The store.** The suites create, delete, rescan and bulk-delete scans. On
  the operator's estate that would be destructive.
* **The policy file.** `POST /api/policy/approve` writes it. The rig points
  `--policy` at its own copy.
* **The Pi configuration.** `POST /api/agent/model` writes the agent's
  `settings.json`, `models.json` and `auth.json`. The rig sets `PI_AGENT_DIR`
  to its own directory.
* **The network.** The live stage and the evidence verifier refuse to dial a
  loopback address (`jsscan-net`'s netguard), and a real target must not be
  scanned by a test. The crawl flow is covered by the Rust integration tests,
  which use a local server through the crawl's own dial path, and the dashboard
  flows are covered against synthetic data.

## Running it

```bash
bash harness/tests/stress/rig.sh start      # build, seed, serve on 8081
python3 harness/tests/stress/stress_api.py       # the REST surface
node    harness/tests/stress/stress_ui.mjs        # every button, every view
bash harness/tests/stress/rig.sh stop
```

Both suites exit non-zero on the first failure they find, and print a summary
line. The UI suite needs Edge (the path is at the top of the script) and a
free CDP port.

## What the API suite covers

Every route in `cmd/serve/server.go`: the happy path, the malformed request,
the unknown scan id, the wrong method, and the paths that must refuse. It
walks the whole scan lifecycle — create, read, exclude, schedule, crawl,
verify, replay, scope, evidence, policy, agent model, agent events, diff,
rescan, stop, delete — and checks the things a caller would notice: that the
operator's own token is absent from the read path, that the fingerprint's
counts match the endpoints, that every export format answers.

## What the UI suite covers

It boots the real UI, walks all ten views, and **clicks every control it
finds** — a work queue, because clicking a tab reveals controls that were not
in the DOM before. A click fails the run if it raises a console error, an
exception, leaves the page blank, or leaves the dashboard's own error banner
on screen. Then it drives the flows that need input: the start form, the
out-of-scope exclusions, the monitor, the URI search, the evidence verifier
through its confirmation, the command palette, and the delete through its
confirmation.

## The seed

`crates/jsscan-store/examples/stress_seed.rs` writes a synthetic scan with
hosts, names, URLs, params, secrets, findings, nuclei results, auth-diff rows
and evidence — so every tab has something real to render. The data is
invented; nothing is fetched. `rig.sh` builds and runs it before the server
opens the store.

## What it found

The suite is the reason `cmd/serve/handlers_notfound_test.go` exists: every
id-scoped endpoint now answers 404 for a scan that does not exist, and the
schedule buttons no longer throw a TypeError. See changelog §3.60.
