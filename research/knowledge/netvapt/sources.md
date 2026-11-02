# Canonical sources

Short forms used in `methodology.md` and `ports/*.md`, with what each source actually covers.
Prefer the primary document; a secondary summary is not a citation.

## Standards and frameworks

| Source | Covers |
| --- | --- |
| NIST SP 800-115 | Technical security testing: planning, discovery, service identification, vulnerability analysis, exploitation, post-exploitation, reporting |
| NIST SP 800-52r2 | TLS server/client configuration and cipher guidance |
| NIST SP 800-123 | General server security and hardening |
| NIST SP 800-41r1 | Firewall and firewall-policy guidance |
| NIST SP 800-82r3 | OT/ICS security and architecture |
| NIST SP 800-63B | Digital identity: authenticator and password guidance |
| NIST SP 800-153 | Wireless LAN security |
| NIST SP 800-92 | Log management |
| NIST SP 800-30 | Risk assessment |
| NIST SP 800-154 | Threat modelling |
| NIST SP 800-119 | IPv6 security |
| NIST SP 800-177 | Email security (SPF/DKIM/DMARC) |
| NIST SP 800-187 | LTE/5G security |
| NIST SP 800-121 | Bluetooth security |
| NIST SP 800-98 | RFID security |
| NIST SP 800-161 | Supply-chain risk |
| NIST IR 7695 | CPE naming |
| PTES | Penetration Testing Execution Standard phases and reporting |
| OSSTMM | Open-source security testing methodology |
| OWASP WSTG | Web Security Testing Guide, test IDs by category |
| OWASP ASVS | Application security verification requirements |
| OWASP Cheat Sheets | Topic-specific defensive implementation guidance |
| OWASP Top 10 / API Top 10 / MASVS / Docker Top 10 / Serverless Top 10 / IoT Top 10 | Risk taxonomies |
| MITRE ATT&CK | Adversary techniques with IDs (T####/T####.###) |
| CIS Benchmarks / CIS Controls v8 | Hardening baselines and control set |
| CVSS v4.0 | Severity scoring |
| EPSS | Exploit prediction |
| CISA KEV | Known-exploited vulnerability catalogue |
| NVD | CVE records and CPE mapping |
| CA/Browser Forum BRs | Certificate issuance rules |

## Protocol specifications by cluster

| Cluster | Specifications |
| --- | --- |
| TCP/IP | RFC 791 (IPv4), 792 (ICMP), 793/9293 (TCP), 768 (UDP), 826 (ARP), 1191 (PMTUD), 8200 (IPv6), 4861 (ND), 4786 (anycast) |
| DNS | RFC 1034/1035, 2181 (clarifications), 4033–4035 (DNSSEC), 5155 (NSEC3), 6891 (EDNS0), 8484 (DoH), 7858 (DoT), 7208 (SPF), 6376 (DKIM), 7489 (DMARC) |
| TLS | RFC 8446 (TLS 1.3), 5246 (TLS 1.2), 5280 (X.509), 6962 (CT), 8996 (deprecated TLS) |
| HTTP | RFC 9110 (semantics), 9111 (caching), 9112 (HTTP/1.1), 9113 (HTTP/2), 9114 (HTTP/3), 6265 (cookies), 6454 (origin) |
| FTP | RFC 959, 2228 (security), 4217 (TLS) |
| SSH | RFC 4251–4254 (architecture, auth, transport, connection) |
| SMTP | RFC 5321, 3207 (STARTTLS), 4954 (AUTH), 5322 (message format) |
| Telnet | RFC 854, 855 (options), 857/858/859 |
| LDAP | RFC 4510–4519 |
| Kerberos / AD | RFC 4120; MS-ADTS, MS-KILE, MS-SPNEGO, MS-NRPC |
| SMB | MS-SMB2, MS-SPNEGO, MS-RPCE; SMB1/CIFS historical |
| RPC | RFC 1057/1832/5531 (ONC RPC); DCE 1.1; MS-RPCE, MS-EPM |
| NFS | RFC 1094 (v2), 1813 (v3), 7530 (v4), 8881 (v4.1), 5531 (rpcbind) |
| NTP | RFC 5905, 7822 |
| SNMP | RFC 1157, 2578–2580, 3411–3418 |
| NetBIOS | RFC 1001, 1002 |
| LDAP/AD | RFC 4510–4519; MS-ADTS |
| SQL Server | TDS protocol docs; MS-TDS |
| Oracle Net | Oracle Net Services documentation; TNS listener docs |
| MySQL | MySQL 8.0 Reference Manual |
| PostgreSQL | PostgreSQL documentation (protocol, `pg_hba.conf`, roles, SSL) |
| Redis | Redis documentation (ACL, SECURITY, persistence) |
| MongoDB | MongoDB manual (security, roles, wire protocol) |
| Memcached | `protocol.txt` in the memcached source; wiki protocol docs |
| Elasticsearch | Elastic documentation (security, APIs, settings) |
| RDP | MS-RDPBCGR, MS-RDPELE, MS-RDPEGFX, MS-CSSP |
| VNC | RFC 6143 (RFB 3.8) |
| OT/ICS | IEC 62443; NIST SP 800-82r3; vendor protocol docs (Modbus, DNP3, S7) |

## Tool documentation

| Source | Covers |
| --- | --- |
| nmap book and `nmap.org/book/` | Scan types, timing, host discovery, OS detection |
| `nmap.org/nsedoc/` | NSE script names, categories (`safe`, `discovery`, `auth`, `vuln`), arguments |
| `nmap-services` and `script.db` | Canonical port→service names and installed script metadata |
| `nmap-service-probes` | Version-detection probe format |
| p0f documentation | Passive OS fingerprinting |
| ZMap documentation | Internet-scale scanning (authorised only) |
| FoxIO JA4 / Salesforce JA3 | TLS fingerprint formats |
| BloodHound documentation | AD attack-path analysis |
| Atomic Red Team | Technique-level detection tests |

## Vendor documentation

Use the vendor's own current docs for version-specific behaviour. The ones that matter most in
this corpus: Microsoft Learn (AD, SMB, RDP, WinRM, SQL Server), OpenSSH release notes, Red Hat
and Ubuntu security guides, Oracle Net Services, PostgreSQL, MySQL, MongoDB, Redis, Elastic,
Apache/nginx, Cisco/Juniper/Palo Alto/Fortinet administration guides, and the cloud providers'
IAM, metadata-service and storage-security docs.

## Citation rules

1. Cite the document that owns the claim, not a blog that repeats it.
2. Include the section or test ID where one exists.
3. Never invent a CVE, RFC number, WSTG ID or ATT&CK ID.
4. If the only source is vendor documentation that changes by version, say which version.
5. A missing source means the row is a hypothesis — mark it unverified in the report.
