---
name: exposed_services
description: Internet-exposed infrastructure services found during recon — Redis, Elasticsearch/OpenSearch, MongoDB, Memcached, Docker/Kubelet/etcd APIs, RabbitMQ, Jupyter, Prometheus/exporters, Solr, Consul/Vault, FTP/SMB/NFS/rsync, SNMP, VNC — unauthenticated access checks and safe proof
---

# Exposed Network Services

`naabu`/`nmap` find open ports on in-scope IPs; most are fine. These are the
ones where **unauthenticated access is the finding**, with the single read-only
command that proves it. Confirm the IP belongs to the program (ASN/cert/DNS)
before touching it.

Clients preinstalled: `redis-cli`, `mysql`, `psql`, `smbclient`, `nxc`, `snmpwalk`,
`showmount`, `rsync`, `mosquitto_sub`, `swaks`, `ldapsearch`. Not installed:
`mongosh`, `etcdctl` — use the HTTP equivalents (`curl IP:2379/v3/kv/range`
style for etcd) or install on demand with `sudo apt-get install -y`.

```bash
naabu -host <ip-or-list> -top-ports 1000 -silent -o ports.txt
nmap -sV -Pn -p <ports> --script "banner,(default and safe)" <ip> -oN nmap.txt
```

## Service table — probe and signal

| Service (port) | Read-only probe | Vulnerable signal | Stop at |
|---|---|---|---|
| Redis (6379) | `redis-cli -h IP info server` | answers without `NOAUTH` | `INFO` + `DBSIZE`; never `CONFIG SET`/`FLUSHALL`/`SLAVEOF` |
| Elasticsearch / OpenSearch (9200) | `curl IP:9200/_cat/indices?v` | index list with doc counts | names/counts + one redacted doc if PII claim needed |
| Kibana (5601) | `/app/home`, `/api/status` | open UI | screenshot |
| MongoDB (27017) | `nmap -p27017 --script mongodb-info,mongodb-databases IP` (no `mongosh` in the sandbox) | db list without auth | names/sizes |
| CouchDB (5984) | `curl IP:5984/_all_dbs` | list | |
| Memcached (11211) | `printf 'stats\r\n' | nc -q1 IP 11211` | stats | also UDP amplification — report, don't test |
| Cassandra (9042), ClickHouse (8123 `/?query=SELECT%201`), InfluxDB (8086 `/query?q=SHOW+DATABASES`) | | open query | |
| Docker API (2375/2376) | `curl IP:2375/version`, `/containers/json` | open API = host root | version + container list; never create containers |
| Kubelet (10250/10255) | `curl -sk https://IP:10250/pods` | pod list | `cloud/kubernetes` |
| etcd (2379) | `curl IP:2379/version`, then keys only: `curl -s IP:2379/v3/kv/range -d '{"key":"AA==","range_end":"AA==","keys_only":true,"limit":5}'` (base64 keys in the reply) | keys readable (k8s secrets live here) | key names only |
| Kubernetes API (6443) | `curl -sk https://IP:6443/api/v1/namespaces` | anonymous allowed | |
| Consul (8500) | `/v1/agent/self`, `/v1/kv/?keys` | open; script checks enabled = RCE path | |
| Vault (8200) | `/v1/sys/health`, `/v1/sys/seal-status` | unsealed + open paths | |
| RabbitMQ mgmt (15672) | login `guest/guest` only if default creds testing is allowed by the program | admin UI | |
| Jupyter (8888) | `/api/kernels`, `/tree` | no token = code execution | screenshot of tree; don't run code unless allowed |
| Prometheus (9090), node/other exporters (9100+) | `/api/v1/targets`, `/metrics` | internal hostnames, credentials in labels/args | `technologies/grafana_prometheus` |
| Apache Solr (8983) | `/solr/admin/cores?wt=json` | cores listing; old versions CVE-2019-17558 | |
| Spring Boot actuator on alt ports | `/actuator/env`, `/actuator/heapdump` | secrets | `frameworks/springboot` |
| Hadoop YARN (8088) | `/ws/v1/cluster/info` | unauth app submission = RCE | info only |
| FTP (21) | `curl ftp://IP/ --user anonymous:anonymous` | anonymous listing; writable? | listing |
| SMB (445) | `smbclient -N -L //IP`, `nxc smb IP -u '' -p '' --shares` | null-session shares readable | share list + one file name |
| NFS (2049) | `showmount -e IP` | world-exported shares | export list |
| rsync (873) | `rsync rsync://IP/` | modules listing / readable | |
| SNMP (161/udp) | `snmpwalk -v2c -c public IP 1.3.6.1.2.1.1` | public community | system MIB; `private` write community = critical |
| VNC (5900) | `nmap --script vnc-info` | `None` security type | screenshot only if allowed |
| RDP (3389), SSH (22) | banners/NLA status | exposure is not a finding; outdated versions → `version_hunting` | |
| SMTP (25) | open relay test only with your own addresses (`swaks --to you@yours --from you@yours --server IP`) | relays to external domains | |
| Database ports (3306/5432/1433/1521) | banner/version; default/empty creds only if the program allows credential testing | | |
| Industrial/IoT (502 Modbus, 1883 MQTT, 47808 BACnet) | MQTT `mosquitto_sub -h IP -t '#' -C 5` | open broker with real topics | **read-only**, never publish |

## Proof standard

- Ownership evidence for the IP, the exact command and response, and the data class reachable (counts, names). One redacted record maximum when needed to show PII.

## Anti-patterns

- Writing, deleting or reconfiguring anything (Redis `CONFIG SET`, Elasticsearch deletes, MongoDB drops, MQTT publish).
- Brute-forcing credentials on services.
- Reporting open ports/banners (SSH, RDP, HTTPS) without an access issue.
- Testing IPs not tied to the program (shared hosting, CDN edges).

## Tells from disclosed reports
- **Paid exposures:** Zeppelin ($35k), open prod Jenkins ($15k), Grafana dashboards ($10k), Spring Actuator ($12.5k, including ATO via heapdump or sessions), the Kubernetes API ($25k), Presto, Selenoid (LFR/SSRF), Tarantool, Memcache, Elasticsearch, JMX, the Cortex API, Confluence.
- **Debug surfaces in production:** PhpDebugBar (Uber admin takeover), Werkzeug console, Laravel Ignition and Telescope.
- Prove it with one read-only call that shows scope (a job list, a dashboard name, the cluster version). Don't change anything.
