"""Support ticket analytics backend: category prediction, trend summaries, evaluation, and reporting."""

from src.analytics.ticket_service import (
    TicketAnalyticsError,
    TicketAnalyticsService,
    TicketModelUnavailableError,
    format_report_csv,
    format_report_markdown,
)

__all__ = [
    "TicketAnalyticsError",
    "TicketAnalyticsService",
    "TicketModelUnavailableError",
    "format_report_csv",
    "format_report_markdown",
]
