# Support Ticket Analysis

## Source

The analysis uses `Problem_statement_requirement/B1_Smart_Data_Masking_PII/data/csv/support_tickets.csv`. The adjacent `support_tickets (2).csv` has the same SHA-256 digest and is a duplicate. The source contains 3,000 rows and 11 columns. Findings below are aggregates from the CSV.

## What the data contains

| Field | Meaning | Completeness |
|---|---|---:|
| `ticket_id` | Ticket identifier | 3,000 / 3,000 |
| `customer_id` | Customer reference | 2,848 / 3,000 |
| `created_ts` | Creation timestamp | 3,000 / 3,000 |
| `channel` | Contact channel | 3,000 / 3,000 |
| `category` | Existing issue label | 3,000 / 3,000 |
| `priority` | Low, medium, or high | 3,000 / 3,000 |
| `ticket_text` | Free text describing the issue | 3,000 / 3,000 |
| `notes` | Additional handling notes | 2,096 / 3,000 |
| `status` | Current ticket status | 3,000 / 3,000 |
| `resolved_ts` | Resolution timestamp when present | 2,819 / 3,000 |
| `assigned_to` | Staff assignment reference | 2,906 / 3,000 |

Creation timestamps span 1 October 2025 to 30 September 2026. The file has 2,984 distinct ticket texts, so duplicate text exists and should be considered when splitting data for model evaluation.

## Main findings

### Issue categories

| Category | Tickets |
|---|---:|
| UPI - Failed Transaction | 327 |
| KYC - Update | 315 |
| Contact Update | 251 |
| Card - Lost/Stolen | 250 |
| Net Banking/App | 213 |
| Fraud Report | 203 |
| Branch Service | 184 |
| Loan Query | 173 |
| Account Statement | 172 |
| Charges Reversal | 167 |
| ATM - Cash Not Dispensed | 146 |
| PAN/TDS | 142 |
| Credit Card - Dispute | 125 |
| Cheque Book | 109 |
| Dormant Account | 97 |
| Nominee Update | 90 |
| NRI/FATCA | 36 |

Failed UPI transactions and KYC updates are the two largest categories. Loan queries account for 173 tickets, which makes them a useful example for the Rahul story.

### Channel, priority and status

| Dimension | Counts |
|---|---|
| Channel | App Chat 950, Email 936, Phone 504, Web Form 249, Social Media 201, Branch 160 |
| Priority | Medium 1,274, Low 1,013, High 713 |
| Status | Closed 2,218, Resolved 601, Open 94, In Progress 87 |

There are 181 tickets marked Open or In Progress. Among 2,819 records with a parseable, nonnegative creation-to-resolution interval, the median is 113.30 hours and the approximate 90th percentile is 214.91 hours. These are elapsed timestamp differences. The CSV does not specify a service target or time zone, so these figures cannot establish an SLA breach.

## First model to build

**Ticket category prediction** is the most direct supervised learning task in this file. Use `ticket_text` as input and the existing `category` as the target. This can suggest an issue category for a new support ticket and display category trends in the dashboard.

1. Split examples into training and held-out evaluation sets. Keep identical texts in the same split and check performance on later tickets where practical.
2. Fit a TF-IDF text vectorizer and a logistic regression classifier on the training set.
3. Measure accuracy, macro F1, per-category precision and recall, and a confusion matrix on held-out examples. The smaller categories need particular attention.
4. Save the trained pipeline and show a prediction for a new ticket alongside its suggested category.
5. Compare results with a majority-category baseline and record the dataset split and model version.

The CSV has no sentiment labels. A sentiment classifier would require separately labeled examples and an evaluation set. No model has been trained or scored in this analysis.

## Suggested demo

Enter a new loan-related support message. Show the predicted category, then show the observed loan-query count and how the dashboard can summarize ticket volumes by channel and status. Explain the held-out evaluation results once the model has been trained.
