# Shopify to Zendesk Webhook Bridge

Automated **Shopify -> n8n / Python -> Zendesk** webhook orchestration with **base64 HMAC-SHA256 signature verification, idempotent webhook deduplication, VIP high-value order escalation, and refund triage**.

## Architecture

```mermaid
flowchart LR
    A[Shopify Webhook orders/paid & refunds/create] --> B[Verify X-Shopify-Hmac-Sha256]
    B -->|Invalid| C[Reject 401]
    B -->|Valid| D{Seen X-Shopify-Webhook-Id?}
    D -->|Yes| E[Skip Duplicate 200]
    D -->|No| F[Route Order / Refund & VIP Check]
    F --> G[Create Zendesk Ticket with Tags & Priority]
```

## Quickstart & Testing

```bash
python3 -m unittest discover -s tests -v
```
