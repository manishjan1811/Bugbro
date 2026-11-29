# Scope compliance report (Bugbro Agent)

- Period: 2026-11-28T23:43:04.129154Z to 2026-11-28T23:43:04.195095Z
- Audit log: `/home/you/engagements/example/.bugbro-agent/audit.jsonl`
- Integrity: verified, 25 entries, head hash `c389d80e92ee5c0f0890275a038470ec088075d63675a5308864b88b43ae05bb`
- Requests sent by the agent's own tools: 4 to 2 hosts
- Attempts blocked by scope or policy: 4
- Approval decisions: 2
- Bugbro pipeline jobs: 0

## Scope files used

- `/home/you/engagements/example/scope.txt` (sha256 `d0c379a6652416f8158dd8c27228400a0ec6ad26a4257e9c99f74dbe45aa4cd9`)

## Hosts contacted

| Host | Requests |
|---|---|
| shop.example.com | 2 |
| api.example.com | 2 |

## Blocked attempts

| Time (UTC) | Tool | Target | Reason |
|---|---|---|---|
| 2026-11-28T23:43:04 | http_request | `https://partner-cdn.example.net/x` | not covered by any in-scope rule |
| 2026-11-28T23:43:04 | http_request | `http://admin.example.com/` | matches an out-of-scope rule |
| 2026-11-28T23:43:04 | http_request | `http://intranet.dev.example.com/` | name is in scope but resolves to a blocked address: 10.20.0.8 is a private/internal/reserved address; requests would hit your own network or cloud metadata, not the target (list it with a + rule if intended) |
| 2026-11-28T23:43:04 | http_request | `http://evil.example.org/` | not covered by any in-scope rule |

## Approvals

| Time (UTC) | Decision | Tool | What | Via |
|---|---|---|---|---|
| 2026-11-28T23:43:04 | approved | http_request | POST http://api.example.com/v1/cart | mcp-elicitation |
| 2026-11-28T23:43:04 | denied | run_bugbro | Bugbro pipeline on example.com: ports (active) | mcp-elicitation |

## Pipeline jobs

| Time (UTC) | Job | Domain | Steps | Tier |
|---|---|---|---|---|
| - | - | - | none | - |

Note: the chain is tamper-evident, not tamper-proof. Keep a copy of the head hash above to prove the log was not changed later. Requests made by external tools inside pipeline jobs (httpx, nuclei and others) are scope-filtered before launch but are not listed one by one here.
