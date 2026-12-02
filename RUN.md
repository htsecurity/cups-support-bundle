# Run

## First time

```sh
uv sync
```

## Use

```sh
uv run cups-support-bundle
uv run cups-support-bundle --json ./support.tar.gz
uv run cups-support-bundle --log-lines 1500
```

## Checks

```sh
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
```

## Build

```sh
uv build
```

The wheel and source archive are written to `dist/`.