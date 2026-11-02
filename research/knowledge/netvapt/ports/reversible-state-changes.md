# Reversible state-change scenarios (per port)

Destructive tests are allowed **only** to this limit: one test object, on a test instance or
test account, with the rollback executed immediately after the observation and verified.
Execute under `reversibility-and-cleanup.md`. If the target is production and the RoE does not
name the change type, the row is a coverage gap, not a test.

Each row proves a permission or configuration fact that a read-only check cannot prove. The
"Action" is deliberately minimal; the "Rollback" is mandatory and is the acceptance test.

| Port | Scenario | Bounded action | Rollback | Verification | Severity |
| --- | --- | --- | --- | --- | --- |
| 21 | Anonymous write | `STOR jsscan_marker.txt` in the writable test directory | `DELE jsscan_marker.txt` | `LIST` no longer shows the marker; delete returns 550 | Medium |
| 21 | Directory creation | `MKD jsscan_test_dir` | `RMD jsscan_test_dir` | `LIST` confirms absence | Low |
| 21 | Rename permission | `RNFR`/`RNTO` a pre-created test file | Rename back to the original name | `LIST` shows original name only | Low |
| 21 | Permission change | `SITE CHMOD 777` on a test file | `SITE CHMOD 644` | `STAT` shows the original mode | Medium |
| 21 | Delete permission | `DELE` a pre-created test file | Re-upload the identical file | `LIST` and hash match the pre-state | Medium |
| 21 | Quota behaviour | `STOR` a 1 MB test file | `DELE` the file | Quota report returns to pre-state | Low |
| 22 | Test account lifecycle | `useradd jsscan_test` with a test shell | `userdel -r jsscan_test` | `id jsscan_test` returns "no such user" | Medium |
| 22 | Authorised-key acceptance | Append a test key to the test account's `authorized_keys` | Remove the appended line | Key auth fails; file hash matches pre-state | Medium |
| 22 | Password-auth policy | Disable password auth on a **test** sshd with a config backup | Restore the backup and reload sshd | Password auth behaves as before; `sshd -t` passes | Medium |
| 22 | Forwarding policy | Enable `AllowTcpForwarding` on a test instance | Restore and reload | `-L` forward is refused again | Low |
| 22 | Account lock state | `usermod -L` the test account | `usermod -U` | `passwd -S` shows the original state | Low |
| 22 | Chroot directory | Create a test SFTP chroot directory | `rmdir` it | `sftp` listing returns to pre-state | Low |
| 23 | Local account lifecycle | Add a test local user on a **test** device | Remove the user | Login fails; running config diff clean | High |
| 23 | Service enablement | Enable Telnet on a test device with a config snapshot | Restore the snapshot | Port closed; config hash matches | Medium |
| 23 | Login banner | Change the banner to a test string | Restore the original banner | Reconnect shows the original text | Low |
| 23 | VTY timeout | Set a 1-minute idle timeout on test VTYs | Restore the configured timeout | Idle disconnect behaves as before | Low |
| 23 | ACL entry | Add one test-source permit entry | Remove the entry | ACL diff clean; test source denied again | Medium |
| 23 | Enable secret | Rotate the enable secret on a **test** device | Restore from the sealed pre-state | Old secret works, new one does not | High |
| 25 | Mailbox lifecycle | Create a test mailbox | Delete the mailbox | `RCPT TO` returns unknown user | Low |
| 25 | Alias lifecycle | Add a test alias | Remove the alias | `RCPT TO` returns unknown user | Low |
| 25 | Message delivery | Send one test message to the test mailbox | Delete the message | Mailbox count returns to pre-state | Low |
| 25 | Relay policy | Permit relay for one test client on a test MTA | Restore the config and reload | Relay from a non-permitted client is refused | High |
| 25 | STARTTLS policy | Toggle STARTTLS on a test instance | Restore and reload | `EHLO` capability list matches pre-state | Medium |
| 25 | Quota behaviour | Set a 1 MB quota on the test mailbox | Restore the original quota | Quota report matches pre-state | Low |
| 53 | Test record | Add one A record in a **lab** zone | Delete the record | `dig` returns NXDOMAIN | Low |
| 53 | Test zone | Create a lab zone | Delete the zone | `SOA` query returns NXDOMAIN | Low |
| 53 | Recursion policy | Disable recursion on a test resolver | Re-enable | `dig +norecurse` behaviour matches pre-state | Medium |
| 53 | Forwarder | Add a test forwarder | Remove it | Resolver config diff clean | Low |
| 53 | Dynamic update | Add one record via `nsupdate` in a lab zone | Delete the record | `dig` returns NXDOMAIN | Medium |
| 53 | Zone TTL | Change the lab zone default TTL | Restore the original TTL | `SOA` minimum matches pre-state | Low |
| 80 | Test content | Write a benign test file in the docroot | Delete the file | `GET` returns 404 | Low |
| 80 | Test vhost | Add a test vhost | Remove it and reload | `curl -H Host:` no longer routes | Low |
| 80 | Redirect rule | Add one test redirect | Remove the rule | Response code and `Location` match pre-state | Low |
| 80 | Security header | Toggle one header on a test vhost | Restore and reload | Header set matches pre-state | Low |
| 80 | Basic-auth user | Add one test user to the test vhost's htpasswd | Remove the line | Request returns 401 again | Medium |
| 80 | Rewrite rule | Add one test rewrite on a test vhost | Restore the config | Request path behaviour matches pre-state | Medium |
| 443 | Test certificate | Swap in a test certificate on a test vhost with a backup | Restore the original cert | `openssl s_client` shows the original serial | Medium |
| 443 | TLS version | Disable one TLS version on a test vhost | Restore and reload | Handshake matrix matches pre-state | Medium |
| 443 | Cipher suite | Remove one cipher suite on a test vhost | Restore and reload | `ssl-enum-ciphers` matches pre-state | Medium |
| 443 | OCSP stapling | Toggle stapling on a test vhost | Restore and reload | `s_client -status` matches pre-state | Low |
| 443 | HSTS header | Toggle HSTS on a test vhost | Restore | `Strict-Transport-Security` matches pre-state | Low |
| 443 | Client certificate | Require a client cert on a test vhost | Restore and reload | Anonymous handshake succeeds again | Medium |
| 8080 | Test deployment | Deploy a benign test context | Undeploy it | Manager listing returns to pre-state | Low |
| 8080 | Management user | Add one test user to the console's user file | Remove the line | Login returns 401/403 again | Medium |
| 8080 | HTTP method | Enable one disabled method on a test context | Restore the setting | `OPTIONS`/method response matches pre-state | Low |
| 8080 | Proxy route | Add one test reverse-proxy route | Remove it | Route no longer resolves | Medium |
| 8080 | Management exposure | Bind a test console to localhost | Restore the bind address | Port is no longer externally reachable | Medium |
| 8080 | Session lifecycle | Create one test session | Invalidate it | Session token is rejected | Low |
| 111 | Test RPC registration | Register a test program with rpcbind | `UNSET` the registration | `rpcinfo -p` no longer lists it | Low |
| 111 | Test export | Add one test NFS export | Remove it and `exportfs -ra` | `showmount -e` matches pre-state | Medium |
| 111 | Test RPC service | Start a test RPC service | Stop it | `rpcinfo -p` matches pre-state | Low |
| 111 | rpcbind ACL | Add one test-source ACL entry | Remove it | `rpcinfo` from the test source is refused again | Medium |
| 111 | Registration mutation | `SET` then `UNSET` a test registration | `UNSET` and verify | Registration list matches pre-state | Low |
| 111 | statd monitor | Add one test host to statd's monitor list | Unmonitor it | `sm-notify` state matches pre-state | Low |
| 123 | Restrict rule | Add one test `restrict` line | Remove it and reload | `ntpq -p`/query behaviour matches pre-state | Medium |
| 123 | Monlist | Enable `monlist` on a test server | Disable it | Mode-6 query returns the pre-state result | Medium |
| 123 | Stratum | Change stratum on a test server | Restore it | `ntpq -p` shows the original stratum | Low |
| 123 | Test peer | Add one test peer | Remove it | Peer list matches pre-state | Low |
| 123 | Clock offset | Offset the test server by 2 seconds | Resync with the upstream | `chronyc tracking` shows normal offset | Medium |
| 123 | Auth key | Rotate a test symmetric key | Restore the key | Authenticated query succeeds with the original key | Medium |
| 135 | Test service | Create one test service | Delete it | `sc query` no longer finds it | Medium |
| 135 | EPM firewall rule | Add one test rule for the endpoint mapper | Remove it | Port reachability matches pre-state | Medium |
| 135 | RPC restrictions | Change RPC restriction policy on a test host | Restore it | `rpcdump` behaviour matches pre-state | Medium |
| 135 | COM registration | Register a benign test COM app | Unregister it | Registry key absent | Medium |
| 135 | Dynamic port range | Change the RPC dynamic port range on a test host | Restore the range | New endpoints use the original range | Medium |
| 135 | Test group membership | Add the test account to a test group | Remove it | Group membership matches pre-state | Low |
| 139 | Test share | Create one test share | Remove it | `net share` matches pre-state | Low |
| 139 | NetBIOS binding | Toggle NetBIOS over TCP/IP on a test host | Restore the setting | `nbtstat` behaviour matches pre-state | Medium |
| 139 | LMHOSTS entry | Add one test entry | Remove it | `nbtstat -c` matches pre-state | Low |
| 139 | Browse master | Change the browse-master preference on a test host | Restore it | Browse list returns to normal | Low |
| 139 | Local account | Create one test local user | Delete it | `net user` no longer lists it | Medium |
| 139 | Share ACL | Add one test ACE to a test share | Restore the captured ACL | `icacls` output matches pre-state | Medium |
| 161 | Community string | Change it on a test device | Restore it | `snmpget` with the original community succeeds | Medium |
| 161 | v3 user | Create one test v3 user | Delete it | `snmpget -v3` fails for that user | Medium |
| 161 | ACL entry | Add one test-source entry | Remove it | `snmpget` from the test source is refused again | Medium |
| 161 | Write view | Grant write to one test OID | Revoke it | `snmpset` is refused again | High |
| 161 | Trap destination | Add one test trap receiver | Remove it | Trap listener receives nothing new | Low |
| 161 | sysLocation | Change the test device's location string | Restore it | `snmpget` returns the original value | Low |
| 389 | Test user | Create one test user | Delete it | `ldapsearch` returns no entry | Medium |
| 389 | Test OU | Create one test OU | Delete it | `ldapsearch` returns no entry | Low |
| 389 | ACL change | Add one test ACL on a test branch | Restore the captured ACL | Read result matches pre-state | Medium |
| 389 | Anonymous bind | Disable anonymous bind on a test instance | Re-enable | `ldapsearch -x` behaves as before | Medium |
| 389 | Test group | Create one test group | Delete it | Group search returns no entry | Low |
| 389 | StartTLS requirement | Require StartTLS on a test instance | Restore | Plain bind behaves as before | Medium |
| 445 | Test share | Create one test share | Remove it | `net share` matches pre-state | Low |
| 445 | Test user | Create one test local user | Delete it | `net user` no longer lists it | Medium |
| 445 | Share ACL | Add one test ACE to a test share | Restore the captured ACL | `icacls` matches pre-state | Medium |
| 445 | SMB signing | Toggle signing on a test server | Restore it | `smbclient` negotiation matches pre-state | Medium |
| 445 | Test file | Write one benign file | Delete it | Directory listing matches pre-state | Low |
| 445 | SMBv1 | Toggle SMBv1 on a test server | Restore it | Dialect negotiation matches pre-state | Medium |
| 1433 | Test database | Create one test database | Drop it | `sys.databases` matches pre-state | Low |
| 1433 | Test login | Create one SQL login | Drop it | `sys.server_principals` matches pre-state | Medium |
| 1433 | Role membership | Add the test login to a test role | Remove it | `sys.server_role_members` matches pre-state | Medium |
| 1433 | `sp_configure` option | Change one option on a test instance | Restore the value and `RECONFIGURE` | `sys.configurations` matches pre-state | Medium |
| 1433 | Test table | Create one test table | Drop it | `sys.tables` matches pre-state | Low |
| 1433 | Linked server | Create one test linked server | Drop it | `sys.servers` matches pre-state | Medium |
| 1521 | Test user | Create one test user | Drop it | `dba_users` matches pre-state | Medium |
| 1521 | Test table | Create one test table | Drop it | `dba_tables` matches pre-state | Low |
| 1521 | Service alias | Add one test alias to the listener | Remove it | `lsnrctl services` matches pre-state | Low |
| 1521 | Listener parameter | Change one listener parameter | Restore and reload | `lsnrctl status` matches pre-state | Medium |
| 1521 | Test role | Create one test role | Drop it | `dba_roles` matches pre-state | Medium |
| 1521 | Directory object | Create one test directory object | Drop it | `dba_directories` matches pre-state | Medium |
| 2049 | Test export | Add one test export | Remove it and `exportfs -ra` | `showmount -e` matches pre-state | Medium |
| 2049 | Mount test | Mount the test export read-only | `umount` | `mount` output matches pre-state | Low |
| 2049 | Test file | Create one benign file in the test export | Delete it | `ls` matches pre-state | Low |
| 2049 | Export option | Change one option on the test export | Restore and re-export | `exportfs -v` matches pre-state | Medium |
| 2049 | Test client | Add one test client to the export | Remove it | `showmount -e` matches pre-state | Medium |
| 2049 | NFS version | Toggle v3/v4 on a test server | Restore it | `rpcinfo -p` matches pre-state | Medium |
| 3306 | Test database | Create one test database | Drop it | `SHOW DATABASES` matches pre-state | Low |
| 3306 | Test user | Create one test user | Drop it | `mysql.user` matches pre-state | Medium |
| 3306 | Grant/revoke | Grant one privilege to the test user | Revoke it | `SHOW GRANTS` matches pre-state | Medium |
| 3306 | Global variable | Change one global variable | Restore it | `SHOW VARIABLES` matches pre-state | Medium |
| 3306 | Test table | Create one test table | Drop it | `SHOW TABLES` matches pre-state | Low |
| 3306 | TLS requirement | Toggle `require_secure_transport` on a test instance | Restore it | Connection behaviour matches pre-state | Medium |
| 3389 | Test account | Create one test local user | Delete it | `net user` no longer lists it | Medium |
| 3389 | RDP group | Add the test user to Remote Desktop Users | Remove it | `net localgroup` matches pre-state | Medium |
| 3389 | NLA | Toggle NLA on a test host | Restore it | RDP negotiation matches pre-state | Medium |
| 3389 | Session timeout | Change the idle/disconnect timeout | Restore it | `qwinsta`/policy matches pre-state | Low |
| 3389 | Firewall rule | Add one test-source rule | Remove it | Port reachability matches pre-state | Medium |
| 3389 | Drive redirection | Toggle drive redirection policy on a test host | Restore it | RDP client behaviour matches pre-state | Low |
| 5432 | Test role | Create one test role | Drop it | `pg_roles` matches pre-state | Medium |
| 5432 | Test database | Create one test database | Drop it | `pg_database` matches pre-state | Low |
| 5432 | Grant/revoke | Grant one privilege to the test role | Revoke it | `information_schema.role_table_grants` matches pre-state | Medium |
| 5432 | pg_hba rule | Add one test line to a **test** cluster's `pg_hba.conf` | Restore the file and reload | `pg_hba_file_rules` matches pre-state | High |
| 5432 | Test table | Create one test table | Drop it | `pg_tables` matches pre-state | Low |
| 5432 | Setting change | Change one setting on a test cluster | `ALTER SYSTEM RESET` and reload | `pg_settings` matches pre-state | Medium |
| 5900 | Test VNC credential | Set a test password on a test server | Restore the original password | Old password authenticates again | Medium |
| 5900 | Security type | Toggle an RFB security type on a test server | Restore it | RFB handshake matches pre-state | Medium |
| 5900 | View-only | Toggle view-only on a test server | Restore it | Input behaviour matches pre-state | Low |
| 5900 | Clipboard/file transfer | Toggle the policy on a test server | Restore it | Client capability matches pre-state | Low |
| 5900 | Allowed host | Add one test-source allowance | Remove it | Connection from the test source is refused again | Medium |
| 5900 | Idle timeout | Change the idle timeout | Restore it | Idle disconnect matches pre-state | Low |
| 6379 | Test key | `SET` one test key | `DEL` it | `EXISTS` returns 0 | Low |
| 6379 | ACL user | Create one test ACL user | `ACL DELUSER` | `ACL LIST` matches pre-state | Medium |
| 6379 | ACL grant/revoke | Grant one command to the test user | Revoke it | `ACL GETUSER` matches pre-state | Medium |
| 6379 | Config parameter | `CONFIG SET` one parameter | Restore and `CONFIG REWRITE` | `CONFIG GET` matches pre-state | Medium |
| 6379 | Test stream | Create one test stream | `DEL` it | `XINFO` returns no stream | Low |
| 6379 | Test replica | Add one test replica | `REPLICAOF NO ONE` | `INFO replication` matches pre-state | Medium |
| 9200 | Test index | Create one test index | Delete it | `_cat/indices` matches pre-state | Low |
| 9200 | Test user/role | Create one test role and user | Delete both | `_security` listing matches pre-state | Medium |
| 9200 | API key | Create one test API key | Invalidate it | Key is rejected | Medium |
| 9200 | Cluster setting | Change one cluster setting | Restore it | `_cluster/settings` matches pre-state | Medium |
| 9200 | ILM policy | Create one test ILM policy | Delete it | `_ilm/policy` matches pre-state | Low |
| 9200 | Snapshot repository | Create one test repository | Delete it | `_snapshot` matches pre-state | Low |
| 11211 | Test item | `set` one test key | `delete` it | `get` returns NOT_FOUND | Low |
| 11211 | SASL user | Add one test SASL user | Remove it | Authentication fails again | Medium |
| 11211 | Max memory | Change `maxbytes` on a test instance | Restore it | `stats settings` matches pre-state | Medium |
| 11211 | Verbosity | Change `verbosity` | Restore it | `stats settings` matches pre-state | Low |
| 11211 | Listener/binding | Change the bind address on a test instance | Restore it | Listening sockets match pre-state | Medium |
| 11211 | UDP mode | Toggle UDP on a test instance | Restore it | `stats` and socket list match pre-state | Medium |
| 27017 | Test database | Create one test database and collection | Drop the database | `show dbs` matches pre-state | Low |
| 27017 | Test user | Create one test user | `dropUser` | `db.getUsers` matches pre-state | Medium |
| 27017 | Role grant/revoke | Grant one role to the test user | Revoke it | `db.getUsers` matches pre-state | Medium |
| 27017 | Test document | Insert one test document | `deleteOne` | `countDocuments` matches pre-state | Low |
| 27017 | Test index | Create one test index | `dropIndex` | `getIndexes` matches pre-state | Low |
| 27017 | Auth toggle | Toggle auth on a **test** instance | Restore it | Connection behaviour matches pre-state | Medium |

## Rules

1. Pre-state is captured before the action, and the rollback is proven on an equivalent test
   object where one exists.
2. One object at a time. Never a table, share, OU, cluster or tenant.
3. Rollback runs immediately after the observation, not at the end of the engagement.
4. If the rollback fails, stop testing and escalate (`reversibility-and-cleanup.md`).
5. Residual risk (audit entries, backups, cached copies) goes in the finding's testing-impact
   field.
