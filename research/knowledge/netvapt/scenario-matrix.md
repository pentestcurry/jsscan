# Scenario matrix

Two views: **engagement scenario → methods**, and **engagement scenario → port files to read
first**.

Method IDs are in `methodology.md`. Port files are in `ports/`.

---

## A. Engagement scenario → methodology

| Scenario | Core sequence (ordered) | Supporting | Primary evidence | Common coverage gap |
| --- | --- | --- | --- | --- |
| External perimeter, black box | B01→B05→B15→C03→D01→D03→D09→F12→F06→F01→F13 | B13, B19, C11, D06, D13, E09, F03, F07, F10 | Host attribution, raw banners, TLS transcript, auth response | CDN origin mistaken for target; banner→CVE without patch proof |
| Internal network, no creds | C02→C09→C01→C03→D09→E11→F13→F14 | C10, D03, F06, G03 (if allowed), I10 | ARP/neighbour table, discovery protocol output, share/SNMP read, segment reachability | Calling a filtered port "closed"; running poison/relay without RoE |
| Internal AD, domain creds | G10→G11→H06→G05→G06→F14→G03 (bounded) | G01, G02, G04, H02, H03, H07, H08 | Identity→rights map, attack path, signing posture, ticket/ACL evidence | Destructive Tier-0 actions; spraying past lockout |
| Web/API, black box | B16→D09→F09→F10→F15→F16→F13→G07→F17→F18 | F19–F23, F24, J07 | Route map, auth model, two-account cross-read, minimal payload proof | 200-every-path SPA treated as content; reading real user data for IDOR |
| Web/API, white box | A04→F26→F18→F19–F24→F25→F30 | F16, G07, G12, I09 | commit/build hash, code location, live reproduction, reachability | Reviewing an undeployed branch |
| Cloud, black box | B08→B05→D09→F12→F18→J07 (needs foothold) | B07, F23, G12 | Public-object listing, endpoint response, leaked-key read-only verification | Hitting a shared CDN/tenant; using a found key beyond proof |
| Cloud, read-only creds | J08→H09→J07→J10→F18→I10 | G10, G12, J09, J11 | Effective-permission call, role chain, trail/log coverage | Reading policy documents without evaluating effective access |
| Assumed breach | A02→H06→G10→H03→H04→H05→I09→H12 | H07, H08, I07, I11 | Path graph, minimal data proof, detection timeline, cleanup log | Touching more hosts than needed; no rollback |
| Wireless | J01→J02→J03→C09→E11 | J04, J05 | Survey, security mode, rogue AP, guest→internal reachability | Deauthing production SSIDs |
| OT / ICS | C15→C02→C09→J12→C10 | D09 (vendor-safe only), E11, F12 | Passive capture, asset inventory, segmentation, exposed HMI | Active scanning that disturbs a control loop |
| Compliance / audit | A05→A11→F05→E11→I10→K06 | F09, F10, G01, G02 | Control-by-control evidence, config baseline diff | Testing off-scope systems to "complete" a control |
| Bug bounty | Parse policy→B15→D09→F15→F12→F17/F18→F30 | B05, F21, F23, F24 | Exact request, account state, reproducible impact | Testing shared infrastructure; retaining user data |
| Red team, objective-based | A02→B11→C03→D09→F12→H03/H04→H05→I09 | I01–I08, G03, H06 | Objective proof, path narrative, detection timeline | Reporting volume of access instead of the objective |
| Remediation retest | K09→A11→F26→original reproduction→F30 | F18 variants, I11 | Original proof re-run, deployed-version proof, variant check | "Assumed fixed" without reproduction |

---

## B. Scenario → port files to read first

| Scenario | Start here | Then |
| --- | --- | --- |
| External perimeter | `443-https`, `80-http`, `8080-http-alt`, `22-ssh`, `3389-rdp`, `25-smtp`, `53-dns` | `21-ftp`, `389-ldap`, `445-smb`, `1433-mssql`, `1521-oracle-tns`, `3306-mysql`, `5432-postgresql`, `6379-redis`, `9200-elasticsearch`, `27017-mongodb` |
| Internal, no creds | `445-smb`, `139-netbios`, `389-ldap`, `135-msrpc`, `161-snmp`, `2049-nfs` | `21-ftp`, `23-telnet`, `111-rpcbind`, `3306-mysql`, `5432-postgresql`, `6379-redis`, `11211-memcached` |
| Internal AD | `389-ldap`, `445-smb`, `135-msrpc`, `139-netbios`, `3389-rdp` | `53-dns`, `161-snmp`, `1433-mssql` |
| Web/API | `80-http`, `443-https`, `8080-http-alt` | `9200-elasticsearch`, `6379-redis`, `27017-mongodb` (exposed backing services) |
| Cloud | `443-https`, `80-http`, `8080-http-alt`, `9200-elasticsearch`, `6379-redis` | `27017-mongodb`, `11211-memcached`, `5432-postgresql`, `3306-mysql` |
| Assumed breach | `445-smb`, `3389-rdp`, `22-ssh`, `389-ldap`, `5900-vnc` | `1433-mssql`, `5432-postgresql`, `6379-redis`, `9200-elasticsearch` |
| Wireless | `80-http`, `443-https`, `8080-http-alt`, `445-smb` | `3389-rdp`, `22-ssh`, `161-snmp` |
| OT / ICS | `161-snmp`, `23-telnet`, `80-http`, `443-https`, `111-rpcbind`, `2049-nfs` | `445-smb`, `3389-rdp` |
| Data-store review | `3306-mysql`, `5432-postgresql`, `1433-mssql`, `1521-oracle-tns`, `27017-mongodb` | `6379-redis`, `9200-elasticsearch`, `11211-memcached`, `2049-nfs` |
| Remote-access review | `22-ssh`, `3389-rdp`, `5900-vnc`, `23-telnet` | `443-https` (VPN/SSO portals), `8080-http-alt` |
| Mail/DNS review | `25-smtp`, `53-dns` | `80-http`/`443-https` (webmail, autodiscover), `389-ldap` |
| File-sharing review | `445-smb`, `139-netbios`, `2049-nfs`, `21-ftp` | `111-rpcbind`, `22-ssh` (SFTP) |

---

## C. Box-type decision table

| Question | Black box answer | White box answer |
| --- | --- | --- |
| Is the service patched? | Version/banner + vendor advisory, confidence noted | Build hash, SBOM, package version, changelog diff |
| Is authorisation enforced? | Two-account cross-read on the live target | Code path + live reproduction |
| Is the network segmented? | Reachability probe across the boundary | IaC/ACL review + probe (drift) |
| Is the cloud role over-broad? | Not answerable without creds | Effective-permission evaluation |
| Is the secret real? | Read-only provider verification | Source location + rotation state |
| Is the detection working? | Not answerable | Purple-team replay against the SIEM |
| Is the crypto weak? | Handshake/cipher enumeration | Config + library version + handshake |
| Is the data exposed? | Minimal read proof | Access policy + minimal read proof |

If the box type cannot answer the question, the report says **"not testable in this scope"**
with the reason. That is a valid result and is better than a guess.
