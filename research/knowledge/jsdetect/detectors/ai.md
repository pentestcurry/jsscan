# AI provider detectors

Citations: `research/17-ai-provider-detectors.md`, `research/18-uncatalogued-credential-families.md`.
Shapes were read from the providers' own detectors/docs; verifiers are read-only.

```json
{
  "id": "jsdetect.openrouter_api_key",
  "type": "openrouter_api_key",
  "pattern": "\\bsk-or-v1-[0-9a-f]{64}\\b",
  "flags": "",
  "severity": "high",
  "validator": "validOpenRouterKey",
  "verifier": {"kind": "http-get", "check": "openrouter_key"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "implemented",
  "reviewed_at": "2026-11-02",
  "source": "research/17-ai-provider-detectors.md",
  "source_url": "https://openrouter.ai/docs",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.groq_api_key",
  "type": "groq_api_key",
  "pattern": "\\bgsk_[A-Za-z0-9]{52}\\b",
  "flags": "",
  "severity": "high",
  "validator": "validGroqKey",
  "verifier": {"kind": "http-get", "check": "groq_key"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "implemented",
  "reviewed_at": "2026-11-02",
  "source": "research/17-ai-provider-detectors.md",
  "source_url": "https://console.groq.com/docs",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.xai_api_key",
  "type": "xai_api_key",
  "pattern": "\\bxai-[A-Za-z0-9]{80}\\b",
  "flags": "",
  "severity": "high",
  "validator": "",
  "verifier": {"kind": "http-get", "check": "xai_key"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "implemented",
  "reviewed_at": "2026-11-02",
  "source": "research/17-ai-provider-detectors.md",
  "source_url": "https://docs.x.ai",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.replicate_api_token",
  "type": "replicate_api_token",
  "pattern": "\\br8_[A-Za-z0-9]{37}\\b",
  "flags": "",
  "severity": "high",
  "validator": "",
  "verifier": {"kind": "http-get", "check": "replicate_token"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "implemented",
  "reviewed_at": "2026-11-02",
  "source": "research/17-ai-provider-detectors.md",
  "source_url": "https://replicate.com/docs",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.perplexity_api_key",
  "type": "perplexity_api_key",
  "pattern": "\\bpplx-[A-Za-z0-9]{48}\\b",
  "flags": "",
  "severity": "medium",
  "validator": "",
  "verifier": {"kind": "none", "reason": "the provider publishes no read-only identity endpoint"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "implemented",
  "reviewed_at": "2026-11-02",
  "source": "research/17-ai-provider-detectors.md",
  "source_url": "https://docs.perplexity.ai",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.openai_api_key",
  "type": "openai_api_key",
  "pattern": "\\bsk-(?:proj-|admin-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\\b",
  "flags": "",
  "severity": "critical",
  "validator": "",
  "verifier": {"kind": "http-get", "check": "openai_key"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "queued",
  "reviewed_at": "",
  "source": "research/17-ai-provider-detectors.md",
  "source_url": "https://platform.openai.com/docs",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.anthropic_api_key",
  "type": "anthropic_api_key",
  "pattern": "\\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{93}AA\\b",
  "flags": "",
  "severity": "critical",
  "validator": "",
  "verifier": {"kind": "http-get", "check": "anthropic_key"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "queued",
  "reviewed_at": "",
  "source": "research/17-ai-provider-detectors.md",
  "source_url": "https://docs.anthropic.com",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.huggingface_org_token",
  "type": "huggingface_org_token",
  "pattern": "\\bapi_org_[a-z]{34}\\b",
  "flags": "",
  "severity": "high",
  "validator": "",
  "verifier": {"kind": "http-get", "check": "huggingface_whoami"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "queued",
  "reviewed_at": "",
  "source": "research/17-ai-provider-detectors.md",
  "source_url": "https://huggingface.co/docs",
  "retrieved_at": "2026-11-02"
}
```

```json
{
  "id": "jsdetect.gemini_api_key",
  "type": "gemini_api_key",
  "pattern": "\\b(?:master|account)-[A-Za-z0-9]{20}\\b",
  "flags": "",
  "severity": "high",
  "validator": "",
  "verifier": {"kind": "none", "reason": "no read-only identity endpoint; the probe would be a paid API call"},
  "bench_rows": 1,
  "public_by_design": false,
  "safety": "passive",
  "status": "implemented",
  "reviewed_at": "2026-11-02",
  "source": "research/18-uncatalogued-credential-families.md",
  "source_url": "https://ai.google.dev/gemini-api/docs",
  "retrieved_at": "2026-11-02"
}
```
