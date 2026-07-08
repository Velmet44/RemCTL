from __future__ import annotations

import json
import logging
from logging.handlers import RotatingFileHandler

from remctl.crypto import KEY_DIR

AUDIT_LOG = KEY_DIR / "audit.log"

_logger: logging.Logger | None = None


def get_logger(max_bytes: int = 10 * 1024 * 1024, backup_count: int = 5) -> logging.Logger:
    global _logger
    if _logger is not None:
        return _logger
    KEY_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    _logger = logging.getLogger("remctl.audit")
    _logger.setLevel(logging.INFO)
    handler = RotatingFileHandler(
        str(AUDIT_LOG),
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    _logger.addHandler(handler)
    _logger.propagate = False
    return _logger


def log_command(
    source_fingerprint: str,
    command: str,
    args: dict,
    outcome: str,
    detail: str | None = None,
) -> None:
    logger = get_logger()
    record = {
        "timestamp": __import__("time").time(),
        "source": source_fingerprint,
        "command": command,
        "args": args,
        "outcome": outcome,
    }
    if detail:
        record["detail"] = detail
    logger.info(json.dumps(record, default=str))
