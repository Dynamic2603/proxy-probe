"""Белый список для статического анализатора Vulture (технические слепые зоны)."""

from proxy_probe.logging import LoggingState, LogLevel
from proxy_probe.models import ExportRank

# Поля датаклассов, участвующие в лексикографическом сравнении order=True
_fields = (
    ExportRank.neg_index,  # type: ignore[misc]
)

# Значения StrEnum и поля LoggingState публичного контракта логирования
_logging_contract = (
    LogLevel.TRACE,
    LogLevel.ERROR,
    LogLevel.CRITICAL,
    LoggingState.stderr_handler_id,  # type: ignore[misc]
    LoggingState.file_handler_id,  # type: ignore[misc]
)
