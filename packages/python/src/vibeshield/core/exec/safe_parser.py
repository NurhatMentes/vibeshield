"""Request-body helper. The implementation lives next to ``safe_json_parse`` so both share every check."""

from .deserialization_protector import enforce_safe_json

__all__ = ["enforce_safe_json"]
