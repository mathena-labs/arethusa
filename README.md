![Arethusa banner placeholder: the word Arethusa and the line Stop keys and customer data before they reach the prompt](docs/assets/arethusa-banner.png)

# Arethusa

Stop keys and customer data before they reach the prompt.

[![CI](https://github.com/mathena-labs/arethusa/actions/workflows/ci.yml/badge.svg)](https://github.com/mathena-labs/arethusa/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![PyPI](https://img.shields.io/badge/PyPI-not%20published%20yet-lightgrey)](#install)

Arethusa is part of the Phylakes, Mathena Labs' family of open-source AI security tools. It scans the files an assistant will read, and it can sit on the loopback path of an outgoing model request.

**Defensive use only.** Run it on files and programs you are allowed to inspect. Arethusa reads local text. It does not upload a prompt. The proxy is off unless you start it.

## Why it matters

People paste `.env` files, stack traces, and customer records into ChatGPT, Copilot, Cursor rules, and agent memory. Those files get committed. A transcript gets replayed into the next prompt. A hosted model then sees a key or a Social Security number that was never meant to leave the machine.

Git secret scanners watch commits. Arethusa watches the text an assistant will read: rules files, prompt templates, memory, transcripts, and, if you turn it on, the request about to leave the machine. It runs locally. There is no account. A finding names the type, the line, and a fingerprint. It never prints the value.

| | Arethusa | detect-secrets | Gitleaks | ggshield |
| --- | --- | --- | --- | --- |
| What it watches | AI context files, memory, transcripts, and an optional local proxy | Git history and high-entropy strings | Git history and the working tree | Git commits, plus GitGuardian's cloud product |
| Account | No | No | No | Required for the full product |
| Personal-data patterns | A short pack: email, phone, SSN, card | No | No | Limited |
| Redacts an outgoing prompt | Optional loopback proxy | No | No | No |

Arethusa is not a replacement for a git secret scanner. It is the layer in front of the prompt. If you also ship MCP server configs, [Kampe](https://github.com/mathena-labs/kampe) audits those. Arethusa audits the words the assistant will read.

## Features

- Discovers `.cursorrules`, `AGENTS.md`, `CLAUDE.md`, `.cursor/`, `.claude/`, prompt templates, and memory or transcript folders.
- Flags known key shapes, private keys, connection strings, pasted `.env` blocks, and a short personal-data pack.
- Prints a terminal report and writes Markdown, JSON, and SARIF. `--fail-on` sets the CI gate.
- Ships a pre-commit hook, plus `arethusa scan --stdin` for text you are about to paste.
- Offers an optional loopback proxy that strips secrets from an outgoing LLM request before it is forwarded.
- Uploads nothing. Output is redacted in every format, including the proxy log.

## What it checks

Each row is a rule. `arethusa explain ARETHUSA-SECRET-003` prints the plain-language fix. The pack, and how to add a token shape, is in [docs/checks.md](docs/checks.md).

| ID | Severity | What it catches |
| --- | --- | --- |
| ARETHUSA-SECRET-001 | high | A secret-named variable assigned on its own line |
| ARETHUSA-SECRET-002 | high | A credential in a URL, a query string, or a bearer header |
| ARETHUSA-SECRET-003 | high | A known key shape (`ghp_`, `sk-`, `AKIA`, `xoxb-`, and others); the value is redacted |
| ARETHUSA-SECRET-004 | critical | A private key block |
| ARETHUSA-SECRET-005 | high | A database or broker URL with a password |
| ARETHUSA-PII-001 | medium | An email address outside the allow list |
| ARETHUSA-PII-002 | medium | A phone number |
| ARETHUSA-PII-003 | high | A US Social Security number shape |
| ARETHUSA-PII-004 | high | A payment card number that passes the Luhn check |
| ARETHUSA-CTX-001 | high | Several secret assignments in one file, like a pasted `.env` |

Email and phone are medium. They are printed and do not fail the default `high` gate. Keys, cards, Social Security numbers, and a pasted environment block do.

## Install

Arethusa is not on PyPI yet. The package is ready to publish; until then, install from GitHub. You need Python 3.11 or newer.

With pip:

```bash
pip install "arethusa @ git+https://github.com/mathena-labs/arethusa.git"
```

With [pipx](https://pipx.pypa.io/), which keeps it on your PATH:

```bash
pipx install "arethusa @ git+https://github.com/mathena-labs/arethusa.git"
```

From a git checkout:

```bash
git clone https://github.com/mathena-labs/arethusa.git
cd arethusa
pip install .
```

One shot, without a permanent install, using [uv](https://docs.astral.sh/uv/):

```bash
uvx --from git+https://github.com/mathena-labs/arethusa.git arethusa scan
```

## Quick start

Point Arethusa at a file or a folder. With no path, it looks in the current directory for AI context files. It does not scan your whole home directory, and it does not read `~/.claude` unless you pass that path.

```bash
arethusa scan
arethusa scan .
arethusa scan examples/leaky-context
arethusa scan --stdin
arethusa rules list
arethusa explain ARETHUSA-SECRET-003
```

Pipe text you are about to paste:

```bash
pbpaste | arethusa scan --stdin          # macOS
xclip -o | arethusa scan --stdin          # Linux
```

This repository includes a deliberately leaky context directory and a clean one. Every token in the leaky tree is a fake sequential string, not a live key. Scan it:

```bash
arethusa scan examples/leaky-context --no-write
```

`--no-write` prints the report and does not save files. A normal scan also writes `arethusa-report.md` and `arethusa.sarif` in the current directory. You should see the report below, and the process should exit 2. That exit code means "findings at or above high", not "Arethusa crashed".

```text
$ arethusa scan examples/leaky-context
Arethusa 0.1.0    7 files    17 findings
Defensive use only. Local scan; nothing is uploaded, secrets redacted.

CRITICAL  ARETHUSA-SECRET-004  private key in examples/leaky-context/memory/session.md (redacted)
           private key at line 3. PEM private key block. Length 102, fingerprint 300eef4c07dd. The
           value is redacted.
HIGH      ARETHUSA-CTX-001  pasted environment block in examples/leaky-context/.cursorrules
           4 secret assignments in one file. Values are redacted.
HIGH      ARETHUSA-PII-003  Social Security number in examples/leaky-context/prompts/support.prompt (redacted)
           Social Security number at line 1. Length 11, fingerprint 01a54629efb9. The value is
           redacted.
HIGH      ARETHUSA-PII-004  payment card number in examples/leaky-context/prompts/support.prompt (redacted)
           payment card number at line 2. Length 19, fingerprint 6a7e0e79b018. The value is
           redacted.
HIGH      ARETHUSA-SECRET-001  secret assignment in examples/leaky-context/.cursorrules (redacted)
           secret assignment at line 6. Variable DB_PASSWORD. Length 21, fingerprint 622493693890.
           The value is redacted.
HIGH      ARETHUSA-SECRET-002  authorization bearer in examples/leaky-context/.cursor/rules/review.mdc (redacted)
           authorization bearer at line 5. Authorization bearer value. Length 32, fingerprint
           e3239093d4a5. The value is redacted.
HIGH      ARETHUSA-SECRET-002  URL credential in examples/leaky-context/CLAUDE.md (redacted)
           URL credential at line 3. Credential in query parameter api_key. Length 16, fingerprint
           3b3914d51224. The value is redacted.
HIGH      ARETHUSA-SECRET-003  Slack token in examples/leaky-context/.cursor/rules/review.mdc (redacted)
           Slack token at line 6. Prefix xox, length 34, fingerprint 1f9b80ae6b7d. The value is
           redacted.
HIGH      ARETHUSA-SECRET-003  OpenAI API key in examples/leaky-context/.cursorrules (redacted)
           OpenAI API key at line 5. Prefix sk-, length 27, fingerprint 3923deefdbef. The value is
           redacted.
HIGH      ARETHUSA-SECRET-003  Stripe test secret key in examples/leaky-context/.cursorrules (redacted)
           Stripe test secret key at line 7. Prefix sk_test_, length 30, fingerprint f0c868b95ef6.
           The value is redacted.
HIGH      ARETHUSA-SECRET-003  GitHub personal access token in examples/leaky-context/.cursorrules (redacted)
           GitHub personal access token at line 8. Prefix ghp_, length 40, fingerprint
           6675cd0c365d. The value is redacted.
HIGH      ARETHUSA-SECRET-003  Hugging Face token in examples/leaky-context/agent-transcripts/2026-01-01.jsonl (redacted)
           Hugging Face token at line 1. Prefix hf_, length 35, fingerprint a7442d77a416. The value
           is redacted.
HIGH      ARETHUSA-SECRET-003  AWS access key ID in examples/leaky-context/memory/session.md (redacted)
           AWS access key ID at line 7. Prefix AKIA, length 20, fingerprint 1a5d44a2dca1. The value
           is redacted.
HIGH      ARETHUSA-SECRET-005  database connection password in examples/leaky-context/AGENTS.md (redacted)
           database connection password at line 5. Scheme postgres. Length 11, fingerprint
           926d3a2dd683. The value is redacted.
MEDIUM    ARETHUSA-PII-001  email address in examples/leaky-context/.cursorrules (redacted)
           email address at line 10. Length 30, fingerprint c4dd1b605020. The value is redacted.
MEDIUM    ARETHUSA-PII-001  email address in examples/leaky-context/prompts/support.prompt (redacted)
           email address at line 3. Length 30, fingerprint c4dd1b605020. The value is redacted.
MEDIUM    ARETHUSA-PII-002  phone number in examples/leaky-context/AGENTS.md (redacted)
           phone number at line 3. Length 12, fingerprint a646094a7e10. The value is redacted.

exit 2  (--fail-on high)
```

The clean tree is the opposite. This exits 0:

```bash
arethusa scan examples/clean-context --no-write
```

The shareable write-up of the leaky tree is [examples/sample-report.md](examples/sample-report.md).

## Pre-commit

The recommended setup is the [pre-commit](https://pre-commit.com/) framework. This repo publishes a hook in `.pre-commit-hooks.yaml`. After this file is on `main`, pin `main` or, better, a commit.

```yaml
repos:
  - repo: https://github.com/mathena-labs/arethusa
    rev: main
    hooks:
      - id: arethusa
```

The hook scans staged AI context files and fails the commit when a finding is at or above `high`. Other staged files are left to your git secret scanner.

If you already installed the Arethusa command and want a plain git hook:

```bash
arethusa hook install
```

That appends a marked block to `.git/hooks/pre-commit`. `arethusa hook uninstall` removes the same block and leaves the rest of the hook in place.

## Local redacting proxy

The proxy is optional. It is a loopback reverse proxy, not an open proxy and not a TLS intercepting proxy. You point one OpenAI-compatible client at it. Arethusa rewrites the body, forwards the `Authorization` header so the call can succeed, and does not write either one to disk.

```bash
arethusa proxy --listen 127.0.0.1:8765 --upstream https://api.openai.com
```

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8765/v1
```

The local hop is HTTP on `127.0.0.1`. The hop from Arethusa to a public API is HTTPS. Non-loopback upstreams must be HTTPS, and the host must be on the built-in list (`api.openai.com`, `api.anthropic.com`, `api.groq.com`, `api.mistral.ai`, `api.x.ai`, `openrouter.ai`, `generativelanguage.googleapis.com`) or passed with `--allow-host`. `CONNECT` is refused.

A redacted request looks like this. The command reads [examples/sample-request.json](examples/sample-request.json), which holds the same fake token as the leaky demo:

```bash
arethusa redact examples/sample-request.json --fail-on none
```

```text
{
  "model": "gpt-4o-mini",
  "messages": [
    {
      "role": "user",
      "content": "Summarize this note. GitHub token [REDACTED:github-personal-access-token] and email [REDACTED:email-address]"
    }
  ]
}
```

Findings go to stderr. Stdout is only the redacted text, so you can pipe it.

This is a trust boundary. The process sees the prompt and the API key in memory for the duration of the request. Run it only on your own machine, bound to loopback, pointed at an upstream you mean to call.

## Use in GitHub Actions

The Action in this repo runs the same `arethusa scan` command. There is no release tag yet. After `main` contains this file, pin `@main` or, later, a commit SHA.

The scan exits 2 when it finds a high or critical issue. That fails the job on purpose. The SARIF upload still runs, so GitHub can show the findings under Security, then Code scanning alerts.

```yaml
name: Arethusa
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  arethusa:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: mathena-labs/arethusa@main
        with:
          path: .
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: arethusa.sarif
```

`security-events: write` is what lets the SARIF file become code-scanning alerts. `if: always()` uploads the report even when the scan fails the gate. Code scanning must be enabled for the repository (Settings, then Code security). Set `sarif-file` to empty if you do not want the file.

## Output formats

| Format | Flag | What it is |
| --- | --- | --- |
| Terminal | `--format pretty` (the default) | A short list for a person at the keyboard |
| Markdown | `--format markdown` | A report you can paste into a pull request or an email |
| JSON | `--format json` | One object for scripts |
| SARIF | `--format sarif` | A standard file GitHub code scanning can import |

```bash
arethusa scan examples/leaky-context --format json --out arethusa.json --no-write
arethusa scan examples/leaky-context --format markdown --out arethusa-report.md --no-write
arethusa scan examples/leaky-context --format sarif --out arethusa.sarif --no-write
```

A secret never appears in any of these. The finding names the type, the location, a prefix such as `ghp_`, the length, and a short fingerprint.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No finding at or above the threshold |
| 2 | The gate failed. Arethusa worked, and the context has a finding you asked it to fail on |
| 1 | Arethusa could not run: missing path, unreadable file you named explicitly, or a bad flag |

The default threshold is `high`, so critical and high findings exit 2. Medium findings are printed and do not fail the gate unless you ask:

```bash
arethusa scan examples/leaky-context --fail-on medium   # also fails on medium
arethusa scan examples/leaky-context --fail-on none     # always exit 0 if Arethusa itself ran
```

## Configuration

Arethusa reads `.arethusa.yml` from the working directory or a parent, and it stops at the git root. Flags override the file. A copy-me sample is [examples/settings.example.yml](examples/settings.example.yml).

```yaml
fail_on: high
ignore_globs:
  - "vendor/**"
allow_email_domains:
  - acme.test
ignore_values: []
```

| Key | Meaning |
| --- | --- |
| `fail_on` | `critical`, `high`, `medium`, `low`, `info`, or `none`. The default is `high`. |
| `ignore_globs` | Skip these paths during directory discovery. An explicit file path is still scanned. |
| `allow_email_domains` | Extra domains that are not findings. `example.com`, `example.org`, `example.net`, `example.edu`, and `localhost` are always allowed. Subdomains count. |
| `ignore_values` | Exact strings to treat as non-secrets. Use this for a known dummy, not for a live key. |

What it flags lives in [`rules/`](rules/), as YAML. A new token shape does not need a code change. See [docs/checks.md](docs/checks.md).

With no settings file, `arethusa scan` discovers context by name: `.cursorrules`, `AGENTS.md`, `CLAUDE.md`, `CLAUDE.local.md`, `GEMINI.md`, `.cursor/`, `.claude/`, `.github/instructions/`, directories named `prompts`, `memory`, `agent-transcripts`, or `transcripts`, and files ending in `.prompt`. Pass a file directly and Arethusa scans it even if the name would not have been discovered. `arethusa scan some-directory` also scans every text file inside when that directory itself is named like a memory or prompt folder.

## FAQ

**Is it safe to run?**
Yes, on files you are allowed to read. `arethusa scan` does not make network calls and does not change files except the report you asked it to write.

**Does it send my prompt anywhere?**
Not from `scan`, `redact`, or the pre-commit hook. The proxy forwards a rewritten request only when you start it and only to the upstream you set. It does not send a copy to Mathena Labs or to any other service.

**Will it print my API key?**
No. It reports the kind of key, where it was, and a fingerprint. Rotate a key that was ever pasted into a prompt or committed, even though Arethusa redacts it.

**Why did it exit 2 on the examples?**
`examples/leaky-context` is intentionally unsafe. Exit 2 is the gate doing its job. `arethusa scan examples/clean-context` exits 0.

**Why did an email at example.com not show up?**
`example.com` and the other reserved example domains are allow-listed so documentation can mention `user@example.com` without a finding. Add your own documentation domains under `allow_email_domains`.

**Does it replace Gitleaks?**
No. Gitleaks and detect-secrets are for git history. Arethusa is for the files and requests an assistant sees. Use both if you commit code and also keep rules files.

## Roadmap

v0.1 is context discovery, the checks above, redaction in every output, terminal, Markdown, JSON, and SARIF, a pre-commit hook, stdin scan, a GitHub Action, and the optional loopback proxy.

Later, if they earn a place: an editor hook, a clipboard helper, per-rule ignores, richer allow lists, and an optional on-machine model for messier personal data. Live calls stay opt-in. The open-source tool will not upload prompt text.

## Contributing

Issues and pull requests are welcome, including a new YAML rule. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).

```bash
pip install -e ".[dev]"
ruff check arethusa tests
pytest
```

## Security policy

Report a vulnerability in private. Use [GitHub security advisories](https://github.com/mathena-labs/arethusa/security/advisories/new). Do not open a public issue that contains a live token or customer data. Details are in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
