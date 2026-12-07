"""Regression tests for partition-aware MinIO/S3 index access."""

import sys
from types import ModuleType, SimpleNamespace

import pytest

from azul_plugin_retrohunt.index_storage import IndexStorageError, S3IndexStorage


class FakeResponse:
    def __init__(self):
        self.closed = False
        self.released = False

    def stream(self, amt):
        assert amt == 1024 * 1024
        yield b"index-data"

    def close(self):
        self.closed = True

    def release_conn(self):
        self.released = True


class FakeMinio:
    def __init__(self, endpoint, **kwargs):
        self.endpoint = endpoint
        self.options = kwargs
        self.response = FakeResponse()

    def list_objects(self, bucket, *, prefix, recursive):
        assert bucket == "retrohunt-indexes"
        assert prefix == "retrohunt/indices/"
        assert recursive is True
        return iter(
            [
                SimpleNamespace(object_name="retrohunt/indices/windows/lt1m/abc.bgi"),
                SimpleNamespace(object_name="retrohunt/indices/elf/1m-10m/def.ready"),
            ]
        )

    def stat_object(self, bucket, key):
        return SimpleNamespace(size=1234)

    def get_object(self, bucket, key):
        return self.response


@pytest.fixture
def client(monkeypatch):
    minio = ModuleType("minio")
    minio.Minio = FakeMinio
    credentials = ModuleType("minio.credentials")
    for cls in ("AWSConfigProvider", "EnvAWSProvider", "IamAwsProvider"):
        setattr(credentials, cls, type(cls, (), {}))
    credentials.ChainedProvider = lambda providers: providers
    monkeypatch.setitem(sys.modules, "minio", minio)
    monkeypatch.setitem(sys.modules, "minio.credentials", credentials)
    monkeypatch.setenv("AZUL_INDEX_S3_BUCKET", "retrohunt-indexes")
    monkeypatch.setenv("AZUL_INDEX_S3_ENDPOINT", "http://seaweedfs:8333")
    monkeypatch.setenv("AZUL_INDEX_S3_ACCESS_KEY", "access")
    monkeypatch.setenv("AZUL_INDEX_S3_SECRET_KEY", "secret")
    return S3IndexStorage()


def test_minio_connection_options(client):
    assert client.client.endpoint == "seaweedfs:8333"
    assert client.client.options["secure"] is False
    assert client.client.options["access_key"] == "access"


def test_recursive_partition_listing(client):
    assert list(client.list_keys("retrohunt/indices/")) == [
        "retrohunt/indices/windows/lt1m/abc.bgi",
        "retrohunt/indices/elf/1m-10m/def.ready",
    ]


def test_stat_without_download(client):
    assert client.object_size("retrohunt/indices/windows/lt1m/abc.bgi") == 1234


def test_stream_releases_connection(client):
    with client.read_chunks("retrohunt/indices/windows/lt1m/abc.bgi") as chunks:
        assert list(chunks) == [b"index-data"]
    assert client.client.response.closed
    assert client.client.response.released


def test_rejects_mismatched_credentials(client, monkeypatch):
    monkeypatch.delenv("AZUL_INDEX_S3_SECRET_KEY")
    with pytest.raises(IndexStorageError, match="Both S3 access and secret keys"):
        S3IndexStorage()


def test_rejects_endpoint_with_path(client, monkeypatch):
    monkeypatch.setenv("AZUL_INDEX_S3_ENDPOINT", "http://seaweedfs:8333/buckets")
    with pytest.raises(IndexStorageError, match="host with optional port"):
        S3IndexStorage()


def test_explicit_endpoint_scheme_overrides_secure_flag(client, monkeypatch):
    monkeypatch.setenv("AZUL_INDEX_S3_ENDPOINT", "https://seaweedfs.example:9000")
    monkeypatch.setenv("AZUL_INDEX_S3_SECURE", "false")
    assert S3IndexStorage().client.options["secure"] is True


def test_credential_provider_used_without_explicit_keys(client, monkeypatch):
    monkeypatch.delenv("AZUL_INDEX_S3_ACCESS_KEY")
    monkeypatch.delenv("AZUL_INDEX_S3_SECRET_KEY")
    storage = S3IndexStorage()
    assert storage.client.options["access_key"] is None
    assert len(storage.client.options["credentials"]) == 3


def test_stream_cleanup_on_exception(client):
    with pytest.raises(RuntimeError, match="processing failed"):
        with client.read_chunks("retrohunt/indices/windows/lt1m/abc.bgi") as chunks:
            next(chunks)
            raise RuntimeError("processing failed")
    assert client.client.response.closed
    assert client.client.response.released
