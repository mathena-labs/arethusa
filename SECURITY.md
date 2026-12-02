# Security policy

Arethusa is a defensive scanner and part of the Phylakes, Mathena Labs' open-source AI security tools. It reads files you point it at. It does not upload prompt text. The optional proxy binds to loopback, rewrites a request body, and forwards it only to an upstream you named.

Use it on files and programs you are allowed to inspect. Do not use findings, or the examples, as instructions for attacking a system you do not own.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please report vulnerabilities privately through [GitHub security advisories](https://github.com/mathena-labs/arethusa/security/advisories/new) for this repository.

Do not open a public issue that contains a live token, a private key, customer data, or an unredacted prompt. If you need to show a finding, replace the secret with a fake of the same shape and include the Arethusa fingerprint only.

What helps a report:

- Arethusa version (`arethusa --version`) and the command you ran
- The check id, if one fired when it should not have, or a redacted snippet if a real issue was missed
- Whether a secret value appeared in terminal output, Markdown, JSON, SARIF, a proxy log, or a forwarded body

A missed detection is a bug. A printed secret is a vulnerability. Arethusa's promise is that output contains the type, the location, and a fingerprint, never the raw value.

## The proxy is a trust boundary

The proxy sees the request in memory, including an `Authorization` header it must forward so the upstream call can succeed. It does not write that header, or the raw body, to disk or to its log. It is not an open proxy and it does not accept `CONNECT`. Bind it to loopback only. Point it at an upstream you intend to call.

## What Arethusa will not do

- No upload of prompt text
- No default network calls from `arethusa scan`
- No open proxy and no TLS interception
- No exploit payloads shipped as checks
- No account or model key required to scan

If a future version adds an editor hook, it will stay on the machine.
