# Query language (vigil-sentinel)

Used by the console's **Hunt** tab, `vigil-sentinel query`, and `GET /api/search?q=`. It is a small, KQL-flavoured filter language. Terms are AND-ed.

| Syntax | Meaning | Example |
|---|---|---|
| `word` | substring of the record summary (case-insensitive) | `mimikatz` |
| `"two words"` | phrase | `"port scan"` |
| `field:value` | field equals value exactly (case-sensitive) | `comm:bash` |
| `field:val*` | wildcard (`*` anywhere; case-insensitive) | `exe:/tmp/*` |
| `-term` | negation of any term | `-source:suricata` |
| `field>=v`, `>`, `<`, `<=` | numeric comparison; severity names allowed | `severity>=high`, `dst_port<1024` |
| `since:` + `30s` `15m` `24h` `7d` `2w` | time window | `since:30m` |
| `ip:x` | src_ip **or** dst_ip | `ip:203.0.113.9` |
| `port:n` | src_port **or** dst_port | `port:4444` |
| `rule:ID` | record matched a rule (substring; wildcards ok) | `rule:VM-10*` |
| `mitre:T…` | ATT&CK technique | `mitre:T1059*` |

## Fields and aliases

`source` · `kind` · `severity`/`sev` · `title` · `summary` · `host` · `pid` · `ppid` · `comm`/`process` · `exe`/`image` · `cmdline`/`cmd` · `user` · `parent`/`parent_comm` · `proto` · `src_ip`/`src` · `src_port`/`sport` · `dst_ip`/`dst` · `dst_port`/`dport` · `direction`/`dir` · `path`/`file` · `domain` · `sha256`/`hash` · `verdict`

## Recipes

```text
severity>=medium -source:suricata since:24h        # what needs a look today
source:suricata comm:*                              # IDS alerts with a known local process
kind:net_connect dir:outbound -dst:192.168.* since:1h
kind:process_exec parent:firefox                    # what the browser launched
rule:VM-30* since:7d                                # persistence-path writes this week
source:vigil-guard verdict:deny                     # blocked executions
ip:203.0.113.9                                      # everything about one address
hash:9f86d081*                                      # where a binary ran
```

Queries compile to parameterized SQL. Values are never interpolated, so a query cannot inject SQL. Results are newest-first. The API takes `limit` (≤ 1000) and `offset`.

From the CLI:

```bash
vigil-sentinel query 'severity>=high since:7d' -n 100
vigil-sentinel query --json 'kind:process_exec comm:curl' | jq -r .cmdline
```
