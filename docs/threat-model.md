# Threat model

SentinelX watches a network, so it is itself a target: an attacker who can make it lie, blind
it, or turn its response actions against the operator has gained more than a single host.

## Assets

| Asset | Why it matters |
| --- | --- |
| Alert and incident history | The record of what happened. Tampering hides an intrusion |
| Audit log | Who did what. Tampering hides an insider |
| Credentials and tokens | Console access, and the ability to approve blocks |
| Evidence artifacts | Hashes are the reason a reviewer can trust them later |
| The response path | A block that hits the wrong host is an outage |
| Captured traffic | Contains payloads, credentials and internal topology |

## Trust boundaries

1. **Internet to console.** Untrusted. Only the console port should be exposed; the API and
   database are meant to sit behind it.
2. **Lab network to sensor.** Semi-trusted. Zeek parses attacker-influenced content, so every
   parser path treats its input as hostile.
3. **Workers to database.** Trusted, but each worker only writes its own tables.
4. **API to firewall.** Deliberately broken. The API writes a blocklist file; a separate
   script applies it. The web tier holds no network privileges.

## Threats and what is done about them

| Threat | Mitigation |
| --- | --- |
| Credential stuffing against the console | bcrypt hashing, per-username and per-source rate limiting with a lockout window |
| Stolen token replay | Short-lived access tokens (30 min default), separate refresh token, both signed with a configurable secret |
| Privilege escalation to approve a block | Role check at the API and in the service; a block cannot be approved by the user who requested it |
| A block aimed at the wrong host | Target validated against the lab CIDRs at proposal and again at execution; public and out-of-range targets refused |
| Malformed Zeek line crashing the pipeline | Parser returns a failure result instead of raising; workers log and continue |
| A malicious log line injecting a rule | Rules are YAML files loaded from disk, not from event content; event fields are never evaluated as code |
| Audit log tampering | Append-only enforced by a PostgreSQL trigger; updates and deletes are rejected by the database |
| Evidence altered after collection | SHA-256 recorded at collection and recomputed on download; a mismatch returns 409 instead of the file |
| Evidence path traversal | Artifact paths resolved against the evidence root; anything outside it is refused |
| Internal addresses leaking to a third party | The IP guard blocks private, loopback, link-local and multicast targets before a request is built |
| Attacker pivoting from the lab to the host | Lab containers share an isolated bridge network; the attacker image has no route out and no host mounts |
| Uploaded PCAP exhausting disk | Upload size cap, magic-byte validation, and parsing in a worker rather than in the request |

## What this does not defend against

- **A compromised host running the stack.** An attacker with root on the API host has the
  database, the evidence and the signing key. Nothing here is designed for that.
- **A malicious insider with admin.** The audit log records what they did, and the two-person
  rule raises the cost of a block, but an admin can still approve their own colleague's
  request and can read everything.
- **Denial of service on the console.** Rate limiting covers login. It does not stop a flood
  of authenticated requests.
- **Supply chain.** Dependencies are pinned by range, not by hash, and there is no SBOM.
- **Encryption at rest.** Postgres and the evidence directory rely on disk encryption being
  configured outside this repository.
- **TLS.** The compose stack terminates plain HTTP; a reverse proxy with certificates is
  expected in front of it and is not included.

## Lab isolation

The attacker and victim containers live on dedicated bridge networks (`172.28.10.0/24` and
`172.28.20.0/24`). The attacker container has no published ports and no route to the host
network. The IP guard in `shared/sentinelx_shared/ip_guards.py` is the second line: even if a
target were passed to the attack runner or the block action, a non-lab address is refused
before anything runs. It rejects public ranges inside a configured lab CIDR too, so a typo in
configuration cannot open the door.
