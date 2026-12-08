# Contributing to `threaded-subdomain-enum`

Thank you for your interest in contributing to `subenum`!

## Development Setup

```bash
uv sync --all-groups
```

## Code Quality Checks

Before opening a pull request, please ensure linting, formatting, and all unit tests pass:

```bash
uv run ruff format .
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```

## Guidelines

- Keep all functions focused, well-typed, and free of `shell=True` subprocess calls.
- Avoid making live network calls in unit tests; mock DNS resolvers via `resolver_factory` and HTTP requests via `httpx.MockTransport`.
- Ensure any HTML rendering changes preserve strict XSS escaping with `html.escape(..., quote=True)`.
- Add or update tests for every bug fix or feature addition.
