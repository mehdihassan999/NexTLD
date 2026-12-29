"""Logging configuration for NexTLD."""

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from config.settings import settings


def setup_logging(level: str = None) -> logging.Logger:
    """
    Configure root logger with console and rotating file handlers.
    """
    log_level_name = (level or settings.log_level or "INFO").upper()
    numeric_level = getattr(logging, log_level_name, logging.INFO)

    log_path = Path(settings.base_dir) / settings.log_file
    log_path.parent.mkdir(parents=True, exist_ok=True)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)

    # Avoid duplicate handlers if called multiple times
    if root_logger.handlers:
        return root_logger

    console_handler = logging.StreamHandler()
    console_handler.setLevel(numeric_level)
    console_handler.setFormatter(formatter)

    file_handler = RotatingFileHandler(
        log_path,
        maxBytes=5 * 1024 * 1024,  # 5 MB
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setLevel(numeric_level)
    file_handler.setFormatter(formatter)

    root_logger.addHandler(console_handler)
    root_logger.addHandler(file_handler)

    return root_logger


def get_logger(name: str) -> logging.Logger:
    """Return a named logger, ensuring logging is initialized."""
    setup_logging()
    return logging.getLogger(name)
