# Negative results (jsdetect)

| id | hypothesis | outcome | reason | evidence | retired_at |
| --- | --- | --- | --- | --- | --- |
| jsdetect.negative.base64_nested | Nested base64 in stored values hides credentials worth a second decode tier | rejected | 27,083 distinct values decoded 1–2 levels: 285 printable decodes, zero credential-shaped, nested level empty; the only credential-looking decodes were SAML XML and WordPress config | `harness/tools/obfuscation-yield.py` on a store copy; changelog §3.108 | 2026-11-02 |
| jsdetect.negative.bare_slack_dash | A bare `slack-` prefix is a useful token shape | rejected | It matched blog slugs and was 100% false positives; the token requires `xox[baprs]-` | `internal/secrets` pinned test; research 01 | 2026-11-02 |
