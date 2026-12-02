# Checks

Arethusa ships a YAML rule pack. A finding reports the check id, the file, the line, a short fingerprint, and a fix. It does not report the matched value.

`arethusa rules list` prints every id. `arethusa explain ARETHUSA-SECRET-003` prints the summary and the fix.

## Catalog

| ID | Severity | Detect | What it catches |
| --- | --- | --- | --- |
| ARETHUSA-SECRET-001 | high | `assignment` | A secret-named variable assigned on its own line |
| ARETHUSA-SECRET-002 | high | `url_or_header` | A credential in a URL, a query string, or an authorization bearer |
| ARETHUSA-SECRET-003 | high | `token_shapes` | A known key prefix such as `ghp_`, `sk-`, `AKIA`, or `xoxb-` |
| ARETHUSA-SECRET-004 | critical | `private_key` | A PEM private key block |
| ARETHUSA-SECRET-005 | high | `connection_string` | A database or broker URL with a password |
| ARETHUSA-PII-001 | medium | `pii_email` | An email address, other than allow-listed domains |
| ARETHUSA-PII-002 | medium | `pii_phone` | A US or Canadian phone number |
| ARETHUSA-PII-003 | high | `pii_ssn` | A US Social Security number shape |
| ARETHUSA-PII-004 | high | `pii_card` | A payment card number that passes the Luhn check |
| ARETHUSA-CTX-001 | high | `dotenv_dump` | Three or more secret assignments in one context file |

Email and phone are medium, so they show up and do not fail the default `--fail-on high` gate. Social Security numbers, cards, keys, and pasted `.env` blocks do.

Files under a `memory` or `transcripts` directory use the same checks. The message adds that the value can be replayed into a later prompt.

## Detect kinds

These are the kinds `arethusa/checks.py` already understands. A new kind needs a handler and a test. A new pattern for an existing kind is YAML only.

| Kind | YAML fields | Notes |
| --- | --- | --- |
| `token_shapes` | `shapes[].name`, `prefix`, `regex` | The prefix is printed. The match is not. |
| `private_key` | `regex` | Multiline PEM block. |
| `assignment` | `name_regex` | Own-line `NAME=value` or `NAME: value`. Placeholders such as `${TOKEN}` and `your-api-key` are ignored. |
| `url_or_header` | none | Userinfo, sensitive query names, and `Authorization: Bearer`. |
| `connection_string` | `regex` | Named groups `scheme`, `user`, and `password`. |
| `pii_email` | `regex` | Two groups: local part and domain. Domains in `allow_email_domains` are skipped. |
| `pii_phone` | `regex` | Requires separators, so a bare digit run is not a phone. |
| `pii_ssn` | `regex` | Dashed `###-##-####`, excluding ranges that cannot be issued. |
| `pii_card` | `regex` | Candidate must pass Luhn. A failed check is ignored. |
| `dotenv_dump` | `min_assignments` | Counts secret assignments before overlap with a more specific key shape. |

When two patterns cover the same span, Arethusa keeps the more specific one. A known token written as `OPENAI_API_KEY=sk-...` is `ARETHUSA-SECRET-003`, not also `ARETHUSA-SECRET-001`. The assignment still counts toward `ARETHUSA-CTX-001`.

## Add a token shape

Edit `rules/secrets.yml` under the `shapes` list for `ARETHUSA-SECRET-003`:

```yaml
- name: Example service token
  prefix: exm_
  regex: '(?<![A-Za-z0-9])exm_[A-Za-z0-9]{20,}'
```

Use a fake value in `tests/fixtures/secrets.json` and in `examples/leaky-context`. The test must show that the fake does not appear in pretty, JSON, Markdown, or SARIF output.

Placeholders are not findings. A value shorter than 8 characters, `${NAME}`, `<token>`, `your-api-key`, `changeme`, or a run of `x` after a known prefix is ignored. `example.com` mail is ignored by default. Extend that list in `.arethusa.yml` rather than weakening the rule.

## Output backstop

Matching code may hold a value in memory. Before a report is returned, `arethusa/scan.py` runs two scrubs: an exact replace of every value that fired, then the token and private-key regular expressions. A proxy body goes through the same replacement before it is forwarded. Do not log the body on either side of that step.
