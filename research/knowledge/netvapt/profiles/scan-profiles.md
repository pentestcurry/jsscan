# Scan profiles (data-driven)

The server renders these; no port list lives in Rust.

`default_ports`: 22, 53, 80, 139, 443, 445, 631, 3389, 8080, 8443, 9100

| id | name | ports | external_only | full_ports | top_ports | advanced | description |
| --- | --- | --- | --- | --- | --- | --- | --- |
| probe | Probe · service ports | default | false | false | false | false | The default service set: SSH, DNS, HTTP(S), SMB, RDP, IPP and the common web ports. Works with every engine. |
| top1000 | Top 1000 TCP | default | true | false | true | false | The external engines' top-1000 port set: broad without the full-scan cost. Needs nmap, RustScan or Naabu. |
| advanced | Advanced recon · top 1000 + versions | default | true | false | true | true | Top-1000 TCP plus full service/version detection on every open port. Needs nmap. |
| web | Web / app | 80,443,3000,5000,7001,7002,8000,8008,8080,8081,8088,8090,8181,8443,8888,9000,9090,9443,10443,18080 | false | false | false | false | HTTP and HTTPS on their common alternate ports, plus local dev and admin panels. |
| windows | Windows / Active Directory | 53,88,135,139,389,445,464,593,636,3268,3269,3389,5985,5986,47001 | false | false | false | false | SMB, RDP, WinRM, Kerberos, LDAP and the AD side ports. |
| database | Data stores | 1433,1434,1521,1830,2181,3306,5432,5672,5984,6379,7474,7687,9042,9092,9160,9200,9300,11211,15672,27017,27018,27019 | false | false | false | false | SQL, Redis, Mongo, Elasticsearch, MQ and the admin consoles they expose. |
| remote | Remote access | 22,23,111,512,513,514,873,2049,3389,5900,5901,5985,5986,10000 | false | false | false | false | SSH, telnet, VNC, NFS, rsync and the remote-management surfaces. |
| ctf | CTF / challenge | 21,22,23,25,53,79,80,110,111,135,139,143,443,445,465,587,993,995,1080,1433,1521,2049,2375,3000,3128,3306,3389,4444,5000,5432,5555,5900,5985,6379,6666,7001,7777,8000,8008,8080,8081,8443,8888,9000,9090,9200,9999,10000,11211,12345,1337,27017,31337,44444,50000 | false | false | false | false | The usual challenge services plus the high ports CTF boxes like to hide behind. |
| full | Full TCP (1-65535) | default | true | true | false | false | Every TCP port. Needs nmap, RustScan or Naabu and can take a long time; Stop is always available. |
| full-identify | Full TCP+UDP with identification | default | true | true | false | true | Every TCP port plus UDP top-1000 with `-sV` version probes. Every open port is identified before hypothesis generation; the generic `service-exposed` stubs are only for ports no probe could name. Needs nmap. |

`default` means "the engine's default set"; the catalog's `default_ports` is the explicit list
an external engine receives.
