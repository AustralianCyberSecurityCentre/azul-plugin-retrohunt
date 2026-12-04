"""Small read-only object-store shim for Retroindexer-published BigGrep files.

Only the publisher writes blobs. The consumer supports legacy flat paths and
partitioned ``<prefix>/<filetype>/<size>/<sha256>.*`` object keys.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Protocol


class IndexStorageError(RuntimeError):
    """Object storage is unavailable or misconfigured."""


class IndexStorage(Protocol):
    """Read-only operations needed to list and fetch published BigGrep indexes."""

    def list_keys(self, prefix: str) -> Iterator[str]:
        """Yield object keys under the requested prefix."""
        ...

    def object_size(self, key: str) -> int:
        """Return the object size in bytes without downloading the object."""
        ...

    @contextmanager
    def read_chunks(self, key: str) -> Iterator[Iterator[bytes]]:
        """Yield a chunk iterator and close any network resources on exit."""
        ...


def _enabled(value: str) -> bool:
    return value.strip().lower() in {"true", "1", "yes", "on"}


class S3IndexStorage:
    """Read published indexes from AWS S3 or an S3-compatible endpoint."""

    def __init__(self):
        try:
            from minio import Minio
            from minio.credentials import (
                AWSConfigProvider,
                ChainedProvider,
                EnvAWSProvider,
                IamAwsProvider,
            )
            from urllib3 import PoolManager, Retry, Timeout
        except ImportError as exc:
            raise IndexStorageError("S3 backend requires minio") from exc

        self.bucket = os.getenv("AZUL_INDEX_S3_BUCKET", "").strip()
        if not self.bucket:
            raise IndexStorageError("AZUL_INDEX_S3_BUCKET is required for S3 storage")

        endpoint = os.getenv("AZUL_INDEX_S3_ENDPOINT", "").strip()
        secure = _enabled(os.getenv("AZUL_INDEX_S3_SECURE", "true"))
        if endpoint.startswith(("http://", "https://")):
            from urllib.parse import urlsplit

            url = urlsplit(endpoint)
            if not url.netloc or url.path not in ("", "/") or url.query or url.fragment:
                raise IndexStorageError("AZUL_INDEX_S3_ENDPOINT must be a host with optional port")
            secure = url.scheme == "https"
            endpoint = url.netloc
        if not endpoint:
            endpoint = "s3.amazonaws.com"
            secure = True

        access = os.getenv("AZUL_INDEX_S3_ACCESS_KEY", "").strip()
        secret = os.getenv("AZUL_INDEX_S3_SECRET_KEY", "").strip()
        if bool(access) != bool(secret):
            raise IndexStorageError("Both S3 access and secret keys must be provided together")

        # Preserve environment/instance-role authentication when explicit keys are absent.
        credentials = None if access else ChainedProvider([EnvAWSProvider(), AWSConfigProvider(), IamAwsProvider()])
        http = PoolManager(
            timeout=Timeout(connect=30, read=60),
            retries=Retry(total=3, backoff_factor=0.2, status_forcelist=[500, 502, 503, 504]),
        )
        self.client = Minio(
            endpoint,
            access_key=access or None,
            secret_key=secret or None,
            secure=secure,
            region=os.getenv("AZUL_INDEX_S3_REGION") or None,
            credentials=credentials,
            http_client=http,
        )

    def list_keys(self, prefix: str) -> Iterator[str]:
        """List all S3 keys recursively, including nested format/size partitions."""
        for obj in self.client.list_objects(self.bucket, prefix=prefix, recursive=True):
            if obj.object_name is not None:
                yield obj.object_name

    def object_size(self, key: str) -> int:
        """Read object size without downloading its body."""
        return int(self.client.stat_object(self.bucket, key).size)

    @contextmanager
    def read_chunks(self, key: str) -> Iterator[Iterator[bytes]]:
        """Stream the object in bounded chunks, releasing its HTTP connection."""
        response = self.client.get_object(self.bucket, key)
        try:
            yield response.stream(amt=1024 * 1024)
        finally:
            response.close()
            response.release_conn()


class AzureIndexStorage:
    """Read published indexes from Azure Blob, using a key or workload identity."""

    def __init__(self):
        try:
            from azure.storage.blob import BlobServiceClient
        except ImportError as exc:
            raise IndexStorageError("Azure backend requires azure-storage-blob") from exc

        container = os.getenv("AZUL_INDEX_AZURE_CONTAINER", "").strip()
        account = os.getenv("AZUL_INDEX_AZURE_ACCOUNT", "").strip()
        endpoint = os.getenv("AZUL_INDEX_AZURE_ENDPOINT", "").strip()
        key = os.getenv("AZUL_INDEX_AZURE_KEY", "").strip()
        if not container:
            raise IndexStorageError("AZUL_INDEX_AZURE_CONTAINER is required")
        if not endpoint:
            if not account:
                raise IndexStorageError("Set AZUL_INDEX_AZURE_ENDPOINT or AZUL_INDEX_AZURE_ACCOUNT")
            endpoint = f"https://{account}.blob.core.windows.net"
        elif not endpoint.startswith(("http://", "https://")):
            endpoint = "https://" + endpoint

        credential = key or None
        if not credential:
            try:
                from azure.identity import DefaultAzureCredential
            except ImportError as exc:
                raise IndexStorageError("Azure keyless authentication requires azure-identity") from exc
            credential = DefaultAzureCredential()
        try:
            self.download_concurrency = int(os.getenv("AZUL_INDEX_AZURE_DOWNLOAD_CONCURRENCY", "4"))
        except ValueError as exc:
            raise IndexStorageError("AZUL_INDEX_AZURE_DOWNLOAD_CONCURRENCY must be an integer") from exc
        if not 1 <= self.download_concurrency <= 16:
            raise IndexStorageError("AZUL_INDEX_AZURE_DOWNLOAD_CONCURRENCY must be between 1 and 16")
        self.container = BlobServiceClient(account_url=endpoint, credential=credential).get_container_client(container)

    def list_keys(self, prefix: str) -> Iterator[str]:
        """List Azure blob names below the requested prefix."""
        for blob in self.container.list_blobs(name_starts_with=prefix):
            yield blob.name

    def object_size(self, key: str) -> int:
        """Read the Azure blob length from its properties."""
        return int(self.container.get_blob_client(key).get_blob_properties().size)

    @contextmanager
    def read_chunks(self, key: str) -> Iterator[Iterator[bytes]]:
        """Stream Azure blob bytes in bounded chunks."""
        stream = self.container.download_blob(key, max_concurrency=self.download_concurrency)
        yield stream.chunks()


def create_storage() -> IndexStorage:
    """Construct the configured Azure Blob or S3 read-only storage client."""
    backend = os.getenv("AZUL_INDEX_BACKEND", "").strip().lower()
    if backend == "azure":
        return AzureIndexStorage()
    if backend == "s3":
        return S3IndexStorage()
    raise IndexStorageError("AZUL_INDEX_BACKEND must be 'azure' or 's3'")


def index_prefix() -> str:
    """Return the validated object-store prefix ending in a slash."""
    raw = os.getenv("AZUL_INDEX_PREFIX", "retrohunt/indices").strip().strip("/")
    if not raw or any(segment in (".", "..") for segment in raw.split("/")):
        raise IndexStorageError("Invalid AZUL_INDEX_PREFIX")
    return raw + "/"
