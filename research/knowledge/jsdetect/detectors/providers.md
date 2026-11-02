# SaaS provider detectors

Citations: `research/18-uncatalogued-credential-families.md`, `research/03-bundle-credentials.md`.

```json
{
  "id": "jsdetect.contentful_personal_access_token",
  "type": "contentful_personal_access_token",
  "pattern": "\\bCFPAT-[A-Za-z0-9_-]{43}\\b",
  "flags": "",
  "severity": "high",
  "validator": "",
  "verifier": {"kind": "http-get", "check": "contentful_organizations"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "implemented",
  "reviewed_at": "2026-11-02",
  "source": "research/18-uncatalogued-credential-families.md",
  "source_url": "https://www.contentful.com/developers/docs/",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.doppler_token",
  "type": "doppler_token",
  "pattern": "\\bdp\\.(?:ct|pt|sa|scim|audit)\\.[A-Za-z0-9]{40,44}\\b",
  "flags": "",
  "severity": "high",
  "validator": "",
  "verifier": {"kind": "http-get", "check": "doppler_me"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "implemented",
  "reviewed_at": "2026-11-02",
  "source": "research/18-uncatalogued-credential-families.md",
  "source_url": "https://docs.doppler.com",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.airtable_personal_access_token",
  "type": "airtable_personal_access_token",
  "pattern": "\\bpat[A-Za-z0-9]{14}\\.[0-9a-f]{64}\\b",
  "flags": "",
  "severity": "high",
  "validator": "",
  "verifier": {"kind": "http-get", "check": "airtable_whoami"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "implemented",
  "reviewed_at": "2026-11-02",
  "source": "research/18-uncatalogued-credential-families.md",
  "source_url": "https://airtable.com/developers",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.mailgun_private_key",
  "type": "mailgun_private_key",
  "pattern": "\\bkey-[0-9a-f]{32}\\b",
  "flags": "",
  "severity": "high",
  "validator": "",
  "verifier": {"kind": "http-get", "check": "mailgun_domains"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "implemented",
  "reviewed_at": "2026-11-02",
  "source": "research/18-uncatalogued-credential-families.md",
  "source_url": "https://documentation.mailgun.com",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.notion_integration_secret",
  "type": "notion_integration_secret",
  "pattern": "\\bsecret_[A-Za-z0-9]{43}\\b",
  "flags": "",
  "severity": "high",
  "validator": "",
  "verifier": {"kind": "http-get", "check": "notion_users"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "queued",
  "reviewed_at": "",
  "source": "research/18-uncatalogued-credential-families.md",
  "source_url": "https://developers.notion.com",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.supabase_project_key",
  "type": "supabase_project_key",
  "pattern": "\\bsbp_[0-9a-f]{40}\\b",
  "flags": "",
  "severity": "high",
  "validator": "",
  "verifier": {"kind": "http-get", "check": "supabase_projects"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "queued",
  "reviewed_at": "",
  "source": "research/18-uncatalogued-credential-families.md",
  "source_url": "https://supabase.com/docs",
  "retrieved_at": "2026-11-02"
}
```
