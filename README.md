# Azul Plugin Retrohunt

Retrohunt searches historical Azul samples using YARA rules and prebuilt [BigGrep](https://github.com/CERT-Polska/biggrep) indexes. **It does not ingest samples or build indexes.** Those tasks belong to the separate `azul-plugin-retroindexer` service.

## How it works

1. **Retroindexer** consumes Azul events, builds `.bgi` indexes and publishes them to S3-compatible object storage (such as SeaweedFS or AWS S3).
2. **Retrohunt** receives a hunt through its API and Redis-backed job queue. Workers discover published indexes, download them to a bounded local cache and split search work across available workers.
3. **Broad phase:** BigGrep searches the local indexes for candidate samples using atoms extracted from the YARA rule.
4. **Narrow phase:** Retrohunt retrieves candidate binaries through Azul Dispatcher and uses YARA-X to verify matches against the full rule.
5. Results and job progress are made available through the Retrohunt API. Hunts can be cancelled, and cached indexes are cleaned up as needed.

Rules that could match without a positive searchable pattern are rejected rather than silently producing incomplete results.

## Index storage

Indexes are stored under a configured object-storage bucket and prefix, partitioned by **file type** and then **size**, for example:

```text
retrohunt/indices/
  windows/lt1m/<index>.bgi
  windows/1m-10m/<index>.bgi
  elf/lt1m/<index>.bgi
  unknown/gte100m/<index>.bgi
```

Index metadata and readiness markers accompany published indexes. Retrohunt currently discovers **all** available index partitions (and supports legacy flat layouts); partitioning prepares the system for more selective downloads later.

The S3 backend uses the **MinIO Python SDK** and supports custom S3-compatible endpoints. Azure Blob storage is also supported where configured. No shared index PVC is required: each worker uses local ephemeral storage for downloaded indexes because BigGrep reads local files. Size the cache and its mounted volume for the expected `.bgi` workload.

## Configuration

Configuration is loaded from environment variables; see `azul_plugin_retrohunt/settings.py` for the complete list and defaults. Relevant settings include:

- `AZUL_INDEX_S3_ENDPOINT`, `AZUL_INDEX_S3_BUCKET`, `AZUL_INDEX_S3_REGION` — S3 location.
- `AZUL_INDEX_S3_ACCESS_KEY`, `AZUL_INDEX_S3_SECRET_KEY` — credentials for authenticated S3 endpoints.
- `PLUGIN_INDEX_CACHE_MAX_BYTES` — maximum size of the local index cache.

Configure the Redis/Dispatcher connections and the appropriate storage backend for your deployment. Keep object-storage credentials in Kubernetes Secrets rather than in source control.

## Development

Python dependencies are managed with `uv` (`pyproject.toml` and `uv.lock`). Native dependencies and bundled BigGrep/YARA-X tools are managed by the project build and container configuration.

```bash
uv sync --group dev
uv run pytest tests/unit -v
uv run ruff check .
uv run ruff format --check .
```

To update the bundled YARA-X CLI, see `update_yarax_binary.sh`. The bundled CLI supplies atom extraction used by the broad-phase planner.
