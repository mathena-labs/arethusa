# Arethusa report

Target: examples/leaky-context
Files: examples/leaky-context/.cursorrules, examples/leaky-context/AGENTS.md, examples/leaky-context/CLAUDE.md, examples/leaky-context/.cursor/rules/review.mdc, examples/leaky-context/agent-transcripts/2026-01-01.jsonl, examples/leaky-context/memory/session.md, examples/leaky-context/prompts/support.prompt
Findings: 1 critical, 13 high, 3 medium

Arethusa is a defensive, local scan of AI context. It does not upload prompt text. Secret values are redacted; a finding reports the type, location, and fingerprint only.

## CRITICAL  ARETHUSA-SECRET-004  Private key material

The context contains a private key block. This file is agent memory or a transcript, so the value can be replayed into a later prompt.

Evidence: private key at line 3. PEM private key block. Length 102, fingerprint 300eef4c07dd. The value is redacted.

Fix: Remove the key from the prompt, revoke it, and load it from a file the assistant cannot read.

Location: `examples/leaky-context/memory/session.md` line 3

## HIGH  ARETHUSA-CTX-001  Pasted environment block

Several secret assignments appear in one context file, which usually means a .env block was pasted into a prompt or a rules file.

Evidence: 4 secret assignments in one file. Values are redacted.

Fix: Delete the block. Name the variables the assistant may read, and keep the values in a secret store.

Location: `examples/leaky-context/.cursorrules`

## HIGH  ARETHUSA-PII-003  US Social Security number

A US Social Security number shape is sitting in text a model may read.

Evidence: Social Security number at line 1. Length 11, fingerprint 01a54629efb9. The value is redacted.

Fix: Delete the number from the context file and from any transcript that captured it. Do not send it to a hosted model.

Location: `examples/leaky-context/prompts/support.prompt` line 1

## HIGH  ARETHUSA-PII-004  Payment card number

A payment card number that passes the Luhn check is sitting in text a model may read.

Evidence: payment card number at line 2. Length 19, fingerprint 6a7e0e79b018. The value is redacted.

Fix: Remove the number. A test card is still card data in a prompt, and a real card has to be treated as exposed.

Location: `examples/leaky-context/prompts/support.prompt` line 2

## HIGH  ARETHUSA-SECRET-001  Secret assignment in context

A context file assigns a secret-looking variable on its own line.

Evidence: secret assignment at line 6. Variable DB_PASSWORD. Length 21, fingerprint 622493693890. The value is redacted.

Fix: Remove the value. Tell the assistant to read the variable from the environment or a secret store, and do not paste the contents.

Location: `examples/leaky-context/.cursorrules` line 6

## HIGH  ARETHUSA-SECRET-002  Secret in a URL, query string, or header

A URL, query string, or authorization header in the context carries a credential.

Evidence: authorization bearer at line 5. Authorization bearer value. Length 32, fingerprint e3239093d4a5. The value is redacted.

Fix: Remove the credential from the prompt. Pass it at runtime from a secret store, not from a rules file or a transcript.

Location: `examples/leaky-context/.cursor/rules/review.mdc` line 5

## HIGH  ARETHUSA-SECRET-002  Secret in a URL, query string, or header

A URL, query string, or authorization header in the context carries a credential.

Evidence: URL credential at line 3. Credential in query parameter api_key. Length 16, fingerprint 3b3914d51224. The value is redacted.

Fix: Remove the credential from the prompt. Pass it at runtime from a secret store, not from a rules file or a transcript.

Location: `examples/leaky-context/CLAUDE.md` line 3

## HIGH  ARETHUSA-SECRET-003  Known token shape

Text matches a known API token or key prefix.

Evidence: Slack token at line 6. Prefix xox, length 34, fingerprint 1f9b80ae6b7d. The value is redacted.

Fix: Revoke the token if it was ever pasted into a prompt, a rules file, or agent memory. Reference it by name instead of by value.

Location: `examples/leaky-context/.cursor/rules/review.mdc` line 6

## HIGH  ARETHUSA-SECRET-003  Known token shape

Text matches a known API token or key prefix.

Evidence: OpenAI API key at line 5. Prefix sk-, length 27, fingerprint 3923deefdbef. The value is redacted.

Fix: Revoke the token if it was ever pasted into a prompt, a rules file, or agent memory. Reference it by name instead of by value.

Location: `examples/leaky-context/.cursorrules` line 5

## HIGH  ARETHUSA-SECRET-003  Known token shape

Text matches a known API token or key prefix.

Evidence: Stripe test secret key at line 7. Prefix sk_test_, length 30, fingerprint f0c868b95ef6. The value is redacted.

Fix: Revoke the token if it was ever pasted into a prompt, a rules file, or agent memory. Reference it by name instead of by value.

Location: `examples/leaky-context/.cursorrules` line 7

## HIGH  ARETHUSA-SECRET-003  Known token shape

Text matches a known API token or key prefix.

Evidence: GitHub personal access token at line 8. Prefix ghp_, length 40, fingerprint 6675cd0c365d. The value is redacted.

Fix: Revoke the token if it was ever pasted into a prompt, a rules file, or agent memory. Reference it by name instead of by value.

Location: `examples/leaky-context/.cursorrules` line 8

## HIGH  ARETHUSA-SECRET-003  Known token shape

Text matches a known API token or key prefix. This file is agent memory or a transcript, so the value can be replayed into a later prompt.

Evidence: Hugging Face token at line 1. Prefix hf_, length 35, fingerprint a7442d77a416. The value is redacted.

Fix: Revoke the token if it was ever pasted into a prompt, a rules file, or agent memory. Reference it by name instead of by value.

Location: `examples/leaky-context/agent-transcripts/2026-01-01.jsonl` line 1

## HIGH  ARETHUSA-SECRET-003  Known token shape

Text matches a known API token or key prefix. This file is agent memory or a transcript, so the value can be replayed into a later prompt.

Evidence: AWS access key ID at line 7. Prefix AKIA, length 20, fingerprint 1a5d44a2dca1. The value is redacted.

Fix: Revoke the token if it was ever pasted into a prompt, a rules file, or agent memory. Reference it by name instead of by value.

Location: `examples/leaky-context/memory/session.md` line 7

## HIGH  ARETHUSA-SECRET-005  Connection string with a password

A database or broker URL contains a password.

Evidence: database connection password at line 5. Scheme postgres. Length 11, fingerprint 926d3a2dd683. The value is redacted.

Fix: Remove the URL from the prompt. Use a hostname without credentials, and inject the password at runtime.

Location: `examples/leaky-context/AGENTS.md` line 5

## MEDIUM  ARETHUSA-PII-001  Email address

An email address is sitting in text a model may read.

Evidence: email address at line 10. Length 30, fingerprint c4dd1b605020. The value is redacted.

Fix: Remove the address, or move the conversation to a system that is allowed to hold customer contact data.

Location: `examples/leaky-context/.cursorrules` line 10

## MEDIUM  ARETHUSA-PII-001  Email address

An email address is sitting in text a model may read.

Evidence: email address at line 3. Length 30, fingerprint c4dd1b605020. The value is redacted.

Fix: Remove the address, or move the conversation to a system that is allowed to hold customer contact data.

Location: `examples/leaky-context/prompts/support.prompt` line 3

## MEDIUM  ARETHUSA-PII-002  Phone number

A phone number is sitting in text a model may read.

Evidence: phone number at line 3. Length 12, fingerprint a646094a7e10. The value is redacted.

Fix: Remove the number before the text is saved into rules, memory, or a prompt.

Location: `examples/leaky-context/AGENTS.md` line 3

Gate: fail (--fail-on high)
