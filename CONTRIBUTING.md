# Contributing to Arethusa

Thanks for helping. Arethusa is a defensive, local scanner, and a piece of the Phylakes, Mathena Labs' family of open-source AI security tools. Please read the [code of conduct](CODE_OF_CONDUCT.md) before participating.

Changes should keep scanning on the machine: no upload of prompt text, no exploit payloads, and no raw secrets in output, logs, or tests. The proxy stays opt-in, bound to loopback, and limited to an allow-listed upstream.

## Setup

Python 3.11 or newer.

```bash
pip install -e ".[dev]"
ruff check arethusa tests
pytest
```

`arethusa scan examples/leaky-context --no-write` exits 2 because the demo context is supposed to fail the default `high` gate. `arethusa scan examples/clean-context --no-write` exits 0.

## Adding a check

Checks are YAML in `rules/`. Read [docs/checks.md](docs/checks.md) before adding one.

- A new token shape or a pattern for an existing detect kind can land as data. Add a fixture in `tests/fixtures/` and a case that shows the fake value does not appear in any report format.
- A new `detect` kind needs a handler in `arethusa/checks.py` and a test.
- Put the id and a one-line description in `README.md` and `docs/checks.md`.
- `examples/leaky-context` should fire every id. `tests/test_scan.py` checks that. Extend the example with a fake, not a live value, when you add an id.
- Do not put a live token, a real private key, or a customer string in the repo. Sequential fakes such as `ghp_` followed by `0-9a-z` are enough.

## Secrets

If you touch matching, the proxy, or reporting, assume any matched value is a secret. The report stores a fingerprint and a location. `arethusa/scan.py` scrubs known token shapes out of the rendered report as a backstop. Do not log file bodies, request bodies, or the `Authorization` header.

## Pull requests

- Keep the diff focused on one change.
- Run `ruff check arethusa tests` and `pytest`.
- Say which check ids you added or changed, and paste a redacted sample if the wording of a finding changed.
- Do not publish to PyPI or push a release tag as part of a contribution. Maintainers cut releases separately.

## Issues

- A crash, a missed file, or a bad report: use the bug template.
- A new check: use the new-rule template, with a fake snippet and a suggested id.
- Anything else: use the feature template.
- A vulnerability: do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your work is licensed under the Apache License 2.0, the same license as the rest of the repository.
