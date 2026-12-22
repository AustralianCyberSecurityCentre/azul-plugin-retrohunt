"""Web UI/API for Retrohunt searches."""

import json
import logging
import uuid
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

import pendulum
import redis
from azul_bedrock import models_network as azm
from fastapi import HTTPException
from pydantic_core import ValidationError
from redis.exceptions import ResponseError

from azul_plugin_retrohunt.models import SERVICE_NAME, SERVICE_VERSION, RetrohuntSubmission
from azul_plugin_retrohunt.settings import RetrohuntSettings

logger = logging.getLogger("retrohunt.service")


class FatalException(Exception):
    """Custom exception used by tests."""

    pass


class CancelException(Exception):
    """Custom Exception used when user cancels hunt."""

    pass


class RetrohuntService:
    """Service to manage hunt getters and setters."""

    RETROHUNT_JOB = "retrohunt-jobs"
    RETROHUNT_GROUP = "retrohunt-workers"

    def __init__(self, redis_client=None):
        self._redis_client = redis_client

    @property
    def redis(self):
        """Start redis client if not in memory. Returns client."""
        if self._redis_client is None:
            settings = RetrohuntSettings().RedisSettings()
            self._redis_client = redis.Redis(
                host=settings.endpoint,
                port=settings.port,
                username=settings.username,
                password=settings.password,
                db=settings.db,
                socket_timeout=None,
            )
        return self._redis_client

    def get_hunts(self, hunt_id: str):
        """Get details of requested retrohunt."""
        raw_event = self.redis.get(hunt_id)
        if raw_event is None:
            raise HTTPException(
                status_code=404,
                detail=f"Retrohunt with id {hunt_id} not found",
            )
        try:
            event = azm.RetrohuntEvent.model_validate_json(raw_event)
        except ValidationError as err:
            logger.exception("Corrupted retrohunt data for id %s", hunt_id)
            raise HTTPException(
                status_code=500,
                detail="Stored retrohunt data is invalid",
            ) from err

        entity = event.entity

        return {"data": entity}

    def list_hunts(self, limit: int = 100):
        """Get the latest list of retrohunts by submission time."""
        cursor = 0
        hunts: OrderedDict[str, azm.RetrohuntEvent.RetrohuntEntity] = OrderedDict()
        while True:
            cursor, keys = self.redis.scan(cursor=cursor, match="hunt_*", count=limit)
            for key in keys:
                if isinstance(key, bytes):
                    key = key.decode()
                raw_data = self.redis.get(key)

                if raw_data is None:
                    continue
                try:
                    event = azm.RetrohuntEvent.model_validate_json(raw_data)
                except ValidationError:
                    # corrupted data
                    logger.exception("Corrupted retrohunt data for id %s", key)
                    self.delete_hunt(key)
                    continue

                hunts[key] = event.entity

                if len(hunts) >= limit:
                    break

            if cursor == 0 or len(hunts) >= limit:
                break

        if not hunts:
            return {"data": []}

        sorted_hunts = sorted(
            hunts.values(),
            key=lambda x: (x.submitted_time is not None, x.submitted_time),
            reverse=True,
        )
        return {"data": sorted_hunts[:limit]}

    def submit_hunt(self, submission: RetrohuntSubmission):
        """Create a new hunt and return it."""
        submitter = submission.submitter
        search = submission.search
        search_type = submission.search_type
        security = submission.security

        now = pendulum.now()
        retrohunt_id = f"hunt_{uuid.uuid4().hex}"
        event = azm.RetrohuntEvent(
            model_version=azm.CURRENT_MODEL_VERSION,
            kafka_key="retrohunt",
            action=azm.RetrohuntEvent.RetrohuntAction.Submitted,
            timestamp=now,
            source=azm.RetrohuntEvent.RetrohuntSource(
                timestamp=now,
                security=security,
                submitter=submitter,
            ),
            author=azm.Author(
                name=SERVICE_NAME,
                version=SERVICE_VERSION,
                category="service",
            ),
            entity=azm.RetrohuntEvent.RetrohuntEntity(
                id=retrohunt_id,
                search_type=search_type,
                search=search,
                status=azm.HuntState.SUBMITTED,
                submitted_time=now,
                updated=now,
                submitter=submitter,
                security=security,
                duration=None,
            ),
        )

        if retrohunt_id is None:
            raise HTTPException(
                status_code=404,
                detail="There was an issue submitting the hunt.",
            )

        try:
            self.redis.xgroup_create(self.RETROHUNT_JOB, self.RETROHUNT_GROUP, id="$", mkstream=True)
        except ResponseError as e:
            if "BUSYGROUP" in str(e):
                pass  # already exists
            else:
                raise

        event_dict = event.model_dump()
        with self.redis.pipeline(transaction=True) as pipe:
            pipe.set(retrohunt_id, json.dumps(event_dict))
            if submission.shards is not None:
                pipe.set(f"retrohunt:{retrohunt_id}:requested_shards", submission.shards)
            pipe.xadd(self.RETROHUNT_JOB, {"hunt_id": retrohunt_id, "action": "Submitted"})
            pipe.execute()

        return retrohunt_id

    def cancel_hunt(self, hunt_id: str):
        """Called when user manually cancels a hunt."""
        # Load raw JSON from Redis
        raw_event = self.redis.get(hunt_id)
        if raw_event is None:
            raise HTTPException(
                status_code=404,
                detail=f"Retrohunt with id {hunt_id} not found",
            )

        # Parse into RetrohuntEvent
        try:
            event = azm.RetrohuntEvent.model_validate_json(raw_event)
        except ValidationError as err:
            logger.exception("Corrupted retrohunt data for id %s", hunt_id)
            raise HTTPException(
                status_code=500,
                detail="Stored retrohunt data is invalid",
            ) from err

        entity = event.entity

        # If terminal delete immediately
        if entity.status in (
            azm.HuntState.COMPLETED,
            azm.HuntState.FAILED,
            azm.HuntState.CANCELLED,
        ):
            logger.info(f"Deleting hunt {hunt_id} immediately (status={entity.status})")
            self.delete_hunt(hunt_id)
            return entity

        # Otherwise mark as cancelled
        now = datetime.now(timezone.utc)
        entity.status = azm.HuntState.CANCELLED
        entity.updated = now

        # Update event metadata
        event.timestamp = now
        event.source.timestamp = now

        # Save updated event back to Redis
        with self.redis.pipeline(transaction=True) as pipe:
            pipe.set(hunt_id, event.model_dump_json())
            pipe.set(f"retrohunt:{hunt_id}:cancel", "user")
            pool = self.redis.get(f"retrohunt:{hunt_id}:pool")
            if pool:
                pipe.zrem(f"retrohunt:pool:{pool.decode() if isinstance(pool, bytes) else pool}:hunts", hunt_id)
            pipe.execute()

        return entity

    @staticmethod
    def _decode(value):
        """Decode Redis keys and values regardless of client response mode."""
        return value.decode() if isinstance(value, bytes) else value

    def _delete_hunt_state(self, hunt_id: str):
        """Remove shard snapshots, manifests, leases and other per-hunt state."""
        # Collect before deleting: mutating the keyspace during SCAN can skip keys.
        cursor = 0
        keys_to_delete = []
        while True:
            cursor, keys = self.redis.scan(cursor=cursor, match=f"retrohunt:{hunt_id}:*", count=200)
            keys_to_delete.extend(keys)
            if cursor == 0:
                break
        for offset in range(0, len(keys_to_delete), 200):
            self.redis.delete(*keys_to_delete[offset : offset + 200])

    def _cleanup_pool_entries(self, hunt_id: str, pool_name: str):
        """Release a hunt's shared scheduler, waiting and worker-slot entries."""
        prefix = f"retrohunt:pool:{pool_name}"
        self.redis.zrem(f"{prefix}:hunts", hunt_id)
        for suffix in ("waiting", "slots"):
            key = f"{prefix}:{suffix}"
            # ZSCAN permits bounded reads without loading a large pool into memory.
            # Don't remove members during iteration, as it can skip others.
            cursor = 0
            members = []
            while True:
                cursor, entries = self.redis.zscan(cursor=cursor, match=f"{hunt_id}:*", count=200, name=key)
                members.extend(member for member, _ in entries)
                if cursor == 0:
                    break
            for offset in range(0, len(members), 200):
                self.redis.zrem(key, *members[offset : offset + 200])

    def delete_hunt(self, hunt_id: str):
        """Delete a hunt and its distributed state, queue reservations and jobs."""
        pool = self.redis.get(f"retrohunt:{hunt_id}:pool")
        # Remove the parent first so the scheduler cannot admit new shards.
        self.redis.delete(hunt_id)
        if pool:
            self._cleanup_pool_entries(hunt_id, self._decode(pool))
        self._delete_hunt_state(hunt_id)

        # ACK before XDEL so removed shard messages do not linger in the group's
        # pending-entry list. The stream also contains the Submitted message.
        stream = self.RETROHUNT_JOB
        cursor = "-"
        while True:
            entries = self.redis.xrange(stream, min=cursor, max="+", count=200)
            if not entries:
                break
            ids = []
            for entry_id, fields in entries:
                decoded = {self._decode(k): self._decode(v) for k, v in fields.items()}
                if decoded.get("hunt_id") == hunt_id:
                    ids.append(entry_id)
            if ids:
                self.redis.xack(stream, self.RETROHUNT_GROUP, *ids)
                self.redis.xdel(stream, *ids)
            cursor = f"({self._decode(entries[-1][0])}"

    def run_periodic_tasks(self):
        """Used in cronjob to remove redis jobs and entries older than cleanup_delay days."""
        now = datetime.now(timezone.utc)
        cutoff_long = RetrohuntSettings().RedisSettings().cleanup_delay
        cutoff_short = RetrohuntSettings().RedisSettings().cleanup_running_delay
        cutoff_30d = now - timedelta(days=cutoff_long)
        cutoff_3d = now - timedelta(days=cutoff_short)
        self._cleanup_hunts(cutoff_30d, cutoff_3d)
        self._cleanup_stream(cutoff_30d, cutoff_3d)
        self._cleanup_locks()
        self._cleanup_orphaned_shards()
        self._cleanup_scheduler_pools()

    def _cleanup_hunts(self, cutoff_long, cutoff_short):
        """Age off completed hunts later than unfinished hunts."""
        logger.info("Cleaning hunts...")
        # Snapshot key names first so deleting a hunt does not disrupt SCAN.
        cursor = 0
        hunt_keys = []
        while True:
            cursor, keys = self.redis.scan(cursor=cursor, match="hunt_*", count=200)
            hunt_keys.extend(keys)
            if cursor == 0:
                break

        for key in hunt_keys:
            hunt_id = self._decode(key)
            raw = self.redis.get(hunt_id)
            if not raw:
                self.delete_hunt(hunt_id)
                continue
            try:
                event = azm.RetrohuntEvent.model_validate_json(raw)
                submitted = event.entity.submitted_time
                if submitted is None:
                    self.delete_hunt(hunt_id)
                    continue
                if submitted.tzinfo is None:
                    submitted = submitted.replace(tzinfo=timezone.utc)
                else:
                    submitted = submitted.astimezone(timezone.utc)
            except (ValidationError, ValueError, TypeError):
                logger.exception("Removing invalid hunt record %s", hunt_id)
                self.delete_hunt(hunt_id)
                continue
            if submitted < cutoff_long or (
                submitted < cutoff_short and event.entity.status != azm.HuntState.COMPLETED
            ):
                logger.info("Ageing off hunt %s", hunt_id)
                self.delete_hunt(hunt_id)

    def _cleanup_stream(self, cutoff_long, cutoff_short):
        """Prune expired submissions and shards, including orphaned messages."""
        logger.info("Cleaning streams...")
        stream = self.RETROHUNT_JOB
        cursor = "-"
        while True:
            entries = self.redis.xrange(stream, min=cursor, max="+", count=200)
            if not entries:
                break
            stale = []
            for entry_id, fields in entries:
                entry_text = self._decode(entry_id)
                timestamp = datetime.fromtimestamp(int(entry_text.split("-", 1)[0]) / 1000, tz=timezone.utc)
                decoded = {self._decode(k): self._decode(v) for k, v in fields.items()}
                hunt_id = decoded.get("hunt_id")
                if timestamp < cutoff_long or not hunt_id:
                    stale.append(entry_id)
                    continue
                raw = self.redis.get(hunt_id)
                if not raw:
                    stale.append(entry_id)
                    continue
                try:
                    event = azm.RetrohuntEvent.model_validate_json(raw)
                    submitted = event.entity.submitted_time
                    if submitted is None:
                        stale.append(entry_id)
                        continue
                    if submitted.tzinfo is None:
                        submitted = submitted.replace(tzinfo=timezone.utc)
                    else:
                        submitted = submitted.astimezone(timezone.utc)
                    if submitted < cutoff_short and event.entity.status != azm.HuntState.COMPLETED:
                        stale.append(entry_id)
                except (ValidationError, ValueError, TypeError):
                    logger.warning("Removing invalid stream entry for hunt %s", hunt_id)
                    stale.append(entry_id)
            if stale:
                self.redis.xack(stream, self.RETROHUNT_GROUP, *stale)
                self.redis.xdel(stream, *stale)
            cursor = f"({self._decode(entries[-1][0])}"

    def _cleanup_orphaned_shards(self):
        """Remove orphaned hunt state without deleting healthy worker locks."""
        logger.info("Cleaning orphaned distributed hunt keys...")
        cursor = 0
        orphan_keys = []
        while True:
            cursor, keys = self.redis.scan(cursor=cursor, match="retrohunt:hunt_*:*", count=200)
            for key in keys:
                key_str = self._decode(key)
                parts = key_str.split(":", 2)
                if len(parts) != 3 or not parts[1].startswith("hunt_"):
                    continue
                # Live locks are owned by the worker and expire by TTL. The
                # separate lock cleanup removes locks with no expiry.
                if parts[2] == "lock":
                    continue
                if not self.redis.exists(parts[1]):
                    orphan_keys.append(key_str)
            if cursor == 0:
                break
        for offset in range(0, len(orphan_keys), 200):
            self.redis.delete(*orphan_keys[offset : offset + 200])

    def _cleanup_scheduler_pools(self):
        """Prune abandoned waiting shards and worker reservations from all pools."""
        logger.info("Cleaning distributed scheduler pools...")
        cursor = 0
        pool_keys = []
        while True:
            cursor, keys = self.redis.scan(cursor=cursor, match="retrohunt:pool:*", count=200)
            pool_keys.extend(keys)
            if cursor == 0:
                break
        now = datetime.now(timezone.utc).timestamp()
        terminal_cache = {}

        def inactive(hunt_id):
            if hunt_id not in terminal_cache:
                raw = self.redis.get(hunt_id)
                if raw is None or self.redis.exists(f"retrohunt:{hunt_id}:cancel"):
                    terminal_cache[hunt_id] = True
                else:
                    try:
                        event = azm.RetrohuntEvent.model_validate_json(raw)
                        terminal_cache[hunt_id] = event.entity.status in {
                            azm.HuntState.COMPLETED,
                            azm.HuntState.FAILED,
                            azm.HuntState.CANCELLED,
                        }
                    except (ValidationError, ValueError, TypeError):
                        terminal_cache[hunt_id] = True
            return terminal_cache[hunt_id]

        for key in pool_keys:
            key_str = self._decode(key)
            if not key_str.endswith((":hunts", ":waiting", ":slots")):
                continue
            suffix = key_str.rsplit(":", 1)[-1]
            cursor = 0
            removals = []
            while True:
                cursor, entries = self.redis.zscan(name=key_str, cursor=cursor, count=200)
                for raw_member, expiry in entries:
                    member = self._decode(raw_member)
                    hunt_id = member if suffix == "hunts" else member.split(":", 1)[0]
                    if suffix == "slots" and expiry <= now:
                        removals.append(raw_member)
                    elif not hunt_id.startswith("hunt_") or inactive(hunt_id):
                        removals.append(raw_member)
                if cursor == 0:
                    break
            for offset in range(0, len(removals), 200):
                self.redis.zrem(key_str, *removals[offset : offset + 200])

    def _cleanup_locks(self):
        """Remove retrohunt job locks that are invalid."""
        logger.info("Cleaning locks...")
        cursor = 0
        pattern = "retrohunt:hunt_*:lock"

        while True:
            cursor, keys = self.redis.scan(cursor=cursor, match=pattern, count=100)

            for key in keys:
                # Normalize key
                key_str = key.decode() if isinstance(key, bytes) else key

                # Check TTL
                ttl = self.redis.ttl(key_str)

                # lock has no expiration (broken)
                if ttl == -1:
                    logger.info(f"Removing broken lock {key} no expiration")
                    self.redis.delete(key_str)
                    continue

                # key does not exist (cleanup)
                if ttl == -2:
                    logger.info(f"Removing broken lock {key} Key does not exist.")
                    self.redis.delete(key_str)
                    continue
            # healthy lock
            if cursor == 0:
                break
