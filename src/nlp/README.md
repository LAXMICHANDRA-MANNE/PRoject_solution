# `src/nlp/` — PII-Scrubbed Ticket Sentiment & Intent Analysis

## Aim & Role in Architecture
Provides lightweight lexicon-based sentiment polarity/urgency scoring on PII-scrubbed support ticket text and natural-language SQL intent parsing used by the AI Agent and ticket triage services.

## Files in This Folder
- **`__init__.py`**: Exports sentiment and intent analysis helpers.
- **`analyzer.py`**:
  - `analyze_text_sentiment` / `analyze_table_sentiment`: Classifies messages (`Urgent / Negative`, `Negative`, `Neutral`, `Positive`) and computes bounded urgency scores without exposing unmasked PII.
  - `parse_nl_intent`: Classifies natural-language requests into structured read-only intents (`summarize`, `risk`, `loans`, etc.).
