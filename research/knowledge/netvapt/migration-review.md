# Migration review — safety classifications

Rows annotated: **1593** across **26** files.
Every migrated row is `status=manual` (never runnable). Rows listed below matched both
a state-changing verb and an observation verb; confirm the class before promoting any of
them.

- 111-rpcbind.md#27: NIS write paths
- 111-rpcbind.md#40: Read-write export breadth
- 111-rpcbind.md#45: rpcbind privilege level
- 111-rpcbind.md#60: Detection: host telemetry for `rpcinfo`
- 11211-memcached.md#21: Command-mix disclosure
- 135-msrpc.md#33: SPOOLSS exposure
- 1433-mssql.md#36: Config — `show advanced options` posture
- 1433-mssql.md#55: Patch — cumulative update currency
- 1521-oracle-tns.md#36: AuthZ — `CREATE ANY PROCEDURE` and `EXECUTE ANY PROCEDURE`
- 1521-oracle-tns.md#53: Trust boundary — directory objects and `UTL_FILE`
- 161-snmp.md#42: Write access classification
- 161-snmp.md#58: Detection: SNMP `SET` audit
- 2049-nfs.md#8: Export table disclosure
- 2049-nfs.md#9: Client mount table disclosure
- 2049-nfs.md#15: AUTH_NONE anonymous acceptance
- 2049-nfs.md#21: `no_root_squash` exposure
- 2049-nfs.md#27: Over-broad CIDR export filter
- 2049-nfs.md#51: Delegation to untrusted clients
- 2049-nfs.md#56: Detection: squash-bypass write attempts
- 2049-nfs.md#59: Detection: mount from unmanaged client
- 22-ssh.md#57: Host key change alerting
- 23-telnet.md#21: Post-login privilege level
- 27017-mongodb.md#48: Oplog and change-stream exposure
- 3306-mysql.md#8: Anonymous account presence
- 3306-mysql.md#9: `mysql.user` readability by low-privilege account
- 3306-mysql.md#10: Grant table exposure breadth
- 3306-mysql.md#14: `FILE` privilege holders
- 3306-mysql.md#22: UDF install path
- 3306-mysql.md#32: `--skip-grant-tables` in use
- 3306-mysql.md#55: Load-balanced inconsistent policy
- 3306-mysql.md#60: Detection: grant change alerting
- 3389-rdp.md#21: Restricted Admin mode posture
- 389-ldap.md#7: Discovery — supportedControl inventory
- 389-ldap.md#8: Discovery — supportedExtension inventory
- 389-ldap.md#34: AuthZ — write rights on sensitive attributes (configuration check)
- 443-https.md#24: HPACK dynamic table size
- 445-smb.md#48: Configuration — Apple/macOS metadata extensions
- 53-dns.md#56: Blue team: zone-change auditing via serial and IXFR journal
- 5432-postgresql.md#19: Server-side file write role grants
- 5432-postgresql.md#24: Untrusted procedural languages
- 5432-postgresql.md#62: Detection: role and grant change alerting
- 5900-vnc.md#48: Vendor default desktop name
- 5900-vnc.md#49: First-run unconfigured state
- 6379-redis.md#16: `MODULE LOAD` reachability (posture only)
- 6379-redis.md#26: `rename-command` posture
- 6379-redis.md#39: Keyspace notification exposure
- 6379-redis.md#44: UNIX socket exposure
- 6379-redis.md#49: ACL key pattern breadth
- 9200-elasticsearch.md#17: Alias exposure
