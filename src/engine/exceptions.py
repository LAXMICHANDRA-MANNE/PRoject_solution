"""Domain exceptions raised during SQL validation and masking policy enforcement."""


class MaskingEngineError(Exception):
    """Base error for query validation or masking failures."""

    code: str = "MASKING_ERROR"

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        if code:
            self.code = code


class QueryValidationError(MaskingEngineError):
    """Raised when SQL syntax is invalid, multi-statement, or non-read-only."""

    code: str = "QUERY_VALIDATION_ERROR"


class PolicyViolationError(MaskingEngineError):
    """Raised when a query attempts to infer, filter, or bypass masked columns."""

    code: str = "POLICY_VIOLATION"
