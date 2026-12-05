# Security and privacy

SATAE analyses untrusted input. This document states the guarantees, the threat model, and the
deployment controls that are implemented versus the ones left to the operator.

## Core guarantee: no execution

Uploaded files are treated as bytes. SATAE does not:

- run, import, load, or debug the sample;
- render documents or open them in an office suite;
- extract archives to disk;
- follow URLs or resolve domains found in the file;
- submit the sample to an external sandbox.

`pefile` parses headers and tables. The document, script, and archive rules read bytes and, for ZIP
containers, use Python's `zipfile` in read mode to inspect names and sizes. No member is extracted.

This is a deliberate trade-off. Static analysis is safer and faster than detonation, but it cannot
observe runtime behavior. Every report says so.

## Threat model

| Actor or risk | In scope | Mitigation |
|---|---|---|
| Malicious file crafted to crash the parser | Yes | Defensive parsing, partial results, per-check failure handling |
| Zip bomb or path traversal in an archive | Yes | Metadata-only inspection; traversal and compression-ratio rules |
| Oversized upload | Yes | Size limit in UI and API |
| Unsupported or disguised file | Yes | Extension allow-list plus magic-number type identification |
| Secret leakage through reports or logs | Yes | Keys are never included in result objects or reports |
| Unauthorized API use on a shared host | Partial | Optional shared API key; put real identity/authorization in front |
| Multi-tenant isolation | No | Single-node local deployment; use a real service boundary before sharing |
| Malware execution during analysis | No execution path | Static-only pipeline |
| Supply-chain compromise of dependencies | Partial | Pinned ranges, CI, review; no lockfile hash pinning yet |
| Model evasion | Acknowledged | Rules, coverage, and analyst review are visible; no claim of robustness |

## Data handling

### Files

- The CLI reads the path directly.
- The UI and API write the upload to a temporary file, analyze it, and delete it in a `finally`
  block.
- The original file is never modified.
- The database stores the analysis result JSON and summary columns, not the file bytes.

### Hashes and metadata

SHA-256, SHA-1, and MD5 are computed locally. The SHA-256 is the only file-derived value sent to
VirusTotal, and only when the user enables reputation and a key is configured.

### Reports

Reports contain the file name, hashes, static evidence, findings, and recommendations. They can
include strings extracted from the sample. Treat a report as sensitive as the sample itself. The
database is local state and should be protected with filesystem permissions and backups appropriate
to the environment.

### Optional integrations

| Integration | Data sent | When | Fallback |
|---|---|---|---|
| VirusTotal | SHA-256 only | User opts in and `VIRUSTOTAL_API_KEY` is set | Intel status `unavailable` or `error`; report continues |
| OpenAI-compatible API | Structured findings, scores, file name, and hash context; never file bytes | User opts in and `OPENAI_API_KEY` is set | Narrative omitted; deterministic report continues |

Review the provider's retention and training policy before enabling either integration on
confidential samples.

## Secrets

- Secrets live in `.env`, which is gitignored. `.env.example` contains only placeholders.
- `SATAE_API_KEY`, `VIRUSTOTAL_API_KEY`, and `OPENAI_API_KEY` are read once at process start.
- Result objects, reports, and logs do not include secret values.
- Rotate a key immediately if it is committed, pasted into an issue, or shared in a screenshot.

## API controls

Implemented:

- Optional `x-api-key` check on every `/v1` route.
- Upload size limit (`SATAE_MAX_UPLOAD_MB`).
- Extension allow-list.
- Request validation with Pydantic.
- CORS allow-list via `SATAE_CORS_ORIGINS`.
- Temporary upload deletion.
- Generic error messages at the CLI boundary; API errors do not echo file contents.

Not implemented:

- User accounts, roles, per-tenant quotas, or audit identity.
- TLS termination inside the app.
- Rate limiting.
- Virus scanning of the uploaded file (the app is the scanner, not a gateway).
- Antivirus/EDR integration.

Do not expose the API directly to the internet. Put it behind a reverse proxy with TLS,
authentication, request-size limits, and rate limiting. Set `SATAE_API_KEY` even on an internal
network, and rotate it.

## Deployment hardening

- Run the container as the provided non-root user.
- Mount the SQLite volume with restrictive permissions.
- Keep `.env` out of the image; pass secrets at runtime.
- Pin and review dependency updates; run `python -m pip list --outdated` periodically.
- Terminate TLS at the proxy, not in Streamlit or Uvicorn.
- Restrict egress. If VirusTotal or the AI provider is not approved, set
  `SATAE_VIRUSTOTAL_ENABLED=false` and `SATAE_AI_ENABLED=false` and block egress at the network layer.
- Back up the SQLite database if history matters. It contains file names and findings.
- Set a retention policy and delete old analyses with the API or the History page.

## Static-analysis limits as a security property

The system cannot prove a file is safe. A clean report means "no implemented static rule fired and
the model did not raise risk", not "the file is harmless". Files can:

- download a second stage at runtime;
- decrypt a payload only in memory;
- abuse a signed binary or a living-off-the-land tool;
- target a vulnerability that static rules do not model;
- behave differently based on environment, date, or user.

Reports state this explicitly. Do not use a benign verdict to bypass organizational policy.

## Behavior model privacy

- The model does not identify a person and must not be used for biometrics or surveillance.
- Trajectories can still be sensitive. Keep them local, retain them only as long as needed, and do not
  send them to third parties by default.
- The AI narrative receives structured features and findings, not raw trajectories, and only when the
  user enables it.
- Accessibility tools, remote desktops, and legitimate automation can look bot-like. Use a challenge
  or rate limit with an appeal path, not a silent permanent block.

## Reporting a vulnerability

Do not open a public issue with an exploitable sample or a secret. Contact the maintainer through the
GitHub profile linked in the README with:

- affected version or commit;
- reproduction steps using a non-destructive fixture;
- impact and any suggested fix;
- whether the issue is already public.

Aim for coordinated disclosure. There is no bug bounty.

## Known gaps

- No independent security audit.
- No fuzzing harness for the PE parser or document rules yet.
- No lockfile with hashes.
- No per-user authorization or audit trail beyond the local database.
- No verified Authenticode chain; signature metadata is advisory and never clears a file.
- The AI narrative is constrained but still an external model; treat its text as untrusted prose.
