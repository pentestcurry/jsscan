# Negative results (netvapt)

A rejected hypothesis stays as a record with `status=retired`, `outcome=rejected` and the
evidence that settled it. Do not delete.

| id | hypothesis | outcome | reason | evidence | retired_at |
| --- | --- | --- | --- | --- | --- |
| netvapt.negative.icmp-only-discovery | ICMP echo alone is enough to enumerate a hardened segment | rejected | Hosts that drop ICMP still answer ARP; an ICMP-only pass silently misses them | ARP sweep comparison in `ports/123-ntp.md` context; NIST SP 800-115 §4 | 2026-11-02 |
| netvapt.negative.banner-equals-version | A service banner is sufficient to match a CVE | rejected | Banners are frequently rewritten by proxies and distro backports; version matching needs a second signal and a patch check | `ports/443-https.md` fingerprint traps; NIST SP 800-115 §5 | 2026-11-02 |
