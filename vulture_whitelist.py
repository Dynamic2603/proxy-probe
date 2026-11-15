"""Белый список для статического анализатора Vulture (технические слепые зоны)."""

from proxy_probe.models import ExportRank

# Поля датаклассов, участвующие в лексикографическом сравнении order=True
_fields = (
    ExportRank.neg_index,  # type: ignore[misc]
)
