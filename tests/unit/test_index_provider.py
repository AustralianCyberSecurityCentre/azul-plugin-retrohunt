"""Object-index provider contract tests; no removed azul-index CLI required."""

import hashlib
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from azul_plugin_retrohunt.index_provider import IndexUnavailable, ObjectIndexProvider


def make_provider(tmp_path, payloads, keys=None):
    prefix = "retrohunt/indices/"

    class Storage:
        def list_keys(self, requested):
            assert requested == prefix
            if keys is None:
                for index_id in payloads:
                    yield f"{prefix}{index_id}.bgi"
                    yield f"{prefix}{index_id}.ready"
            else:
                yield from keys

        def object_size(self, key):
            return len(payloads[key.rsplit("/", 1)[-1][:-4]])

        @contextmanager
        def read_chunks(self, key):
            yield [payloads[key.rsplit("/", 1)[-1][:-4]]]

    settings = SimpleNamespace(
        index_cache_dir=str(tmp_path),
        index_cache_max_bytes=1024,
        index_cache_target_bytes=800,
        index_cache_free_bytes=0,
        index_list_timeout_seconds=10,
        index_fetch_timeout_seconds=10,
        index_download_workers=2,
    )
    return ObjectIndexProvider(settings, storage=Storage())


def test_no_published_indexes_fails_closed(tmp_path, monkeypatch):
    monkeypatch.delenv("AZUL_INDEX_PREFIX", raising=False)
    with pytest.raises(IndexUnavailable, match="No published"):
        make_provider(tmp_path, {}).list_indexes()


def test_invalid_keys_are_ignored(tmp_path, monkeypatch):
    monkeypatch.delenv("AZUL_INDEX_PREFIX", raising=False)
    payload = b"valid index"
    index_id = hashlib.sha256(payload).hexdigest()
    keys = [
        f"retrohunt/indices/../{index_id}.bgi",
        f"retrohunt/indices/../{index_id}.ready",
        f"retrohunt/indices/windows/wrong/{index_id}.bgi",
        f"retrohunt/indices/windows/wrong/{index_id}.ready",
    ]
    with pytest.raises(IndexUnavailable, match="No published"):
        make_provider(tmp_path, {index_id: payload}, keys).list_indexes()


def test_discovery_and_download_preserve_partitioned_key(tmp_path, monkeypatch):
    monkeypatch.delenv("AZUL_INDEX_PREFIX", raising=False)
    payload = b"partitioned index"
    index_id = hashlib.sha256(payload).hexdigest()
    path = f"retrohunt/indices/windows/lt1m/{index_id}"
    provider = make_provider(tmp_path, {index_id: payload}, [path + ".ready", path + ".bgi"])
    assert provider.list_indexes() == [index_id]
    assert provider.index_keys[index_id] == f"windows/lt1m/{index_id}.bgi"
    for batch, *_ in provider.iter_search_batches():
        assert (batch / f"{index_id}.bgi").read_bytes() == payload
    assert (tmp_path / f"{index_id}.bgi").read_bytes() == payload


def test_storage_listing_error_does_not_leak_details(tmp_path, monkeypatch):
    monkeypatch.delenv("AZUL_INDEX_PREFIX", raising=False)
    provider = make_provider(tmp_path, {})

    def failing_listing(_prefix):
        raise RuntimeError("secret credential value")
        yield  # Make this a generator, matching the storage protocol.

    provider.storage.list_keys = failing_listing
    with pytest.raises(IndexUnavailable, match="Failed to list") as exc:
        provider.list_indexes()
    assert "secret credential value" not in str(exc.value)
