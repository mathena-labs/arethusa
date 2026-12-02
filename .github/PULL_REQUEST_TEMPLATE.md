## What changed

<!-- One short paragraph. Name the check ids if you added or edited rules. -->

## How to test

- [ ] `ruff check arethusa tests`
- [ ] `pytest`
- [ ] `arethusa scan examples/leaky-context --no-write` still reports `ARETHUSA-SECRET-004` and exits 2
- [ ] `arethusa scan examples/clean-context --no-write` exits 0

## Secrets

- [ ] No live token, private key, or customer data is in the diff or in a report sample.
- [ ] If a finding's wording changed, the sample in the description is redacted.

## Notes

<!-- Anything a reviewer should know. Screenshots only if the terminal output changed. -->
