"""Redis worker queue abstraction module for Argus async background pipeline tasks."""

from __future__ import annotations

import os
import logging
from typing import Any, Callable

logger = logging.getLogger("argus.worker_queue")

_REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")


def enqueue_task(func: Callable, *args: Any, **kwargs: Any) -> bool:
    """Enqueue a job to Redis background worker queue, or execute asynchronously if Redis is offline."""
    try:
        import redis
        client = redis.Redis.from_url(_REDIS_URL, socket_timeout=2.0)
        client.ping()

        # If redis is online, push to task queue list
        import json
        task_data = {
            "function": func.__name__,
            "args": args,
            "kwargs": kwargs,
        }
        client.rpush("argus_jobs", json.dumps(task_data))
        logger.info("Enqueued task '%s' to Redis queue", func.__name__)
        return True
    except Exception as exc:
        logger.info("Redis worker queue unavailable (%s). Running task in background thread.", exc)
        import threading
        thread = threading.Thread(target=func, args=args, kwargs=kwargs, daemon=True)
        thread.start()
        return False
