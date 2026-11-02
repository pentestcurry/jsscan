# Knowledge packs

Two packs, one contract, separate safety models. Never merge them.

| Pack | Authoring | Compiled | Consumed by |
| --- | --- | --- | --- |
| `netvapt` | `netvapt/` (ports, rules, leads, profiles, methods) | `data/knowledge/netvapt/catalog.json` | Rust `jsscan-server` |
| `jsdetect` | `jsdetect/` (detectors, bench, negative results) | `data/knowledge/jsdetect/catalog.json` | Go `internal/secrets` |

Read `schema.md` for the row contract and `lifecycle.md` for propose → retire.

## Commands

```bash
python research/tools/knowledge/validate.py --all
python research/tools/knowledge/build.py --all
python research/tools/knowledge/build.py --all --check
python research/tools/knowledge/watch.py --pack netvapt --source nmap
python research/tools/knowledge/promote.py --pack netvapt \
  --from incoming/nmap/2026-11-02-smb-signing.md --reviewer <name>
```

## Rules

1. Markdown is the source. Never hand-edit `data/knowledge/**`.
2. A row is a hypothesis, never a command.
3. `state_changing` is never auto-run; it needs a rollback and a human.
4. Retire, do not delete.
5. The compiled artifact carries the version; runtime pins it.
