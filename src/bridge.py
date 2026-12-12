"""Shopify HMAC verification, idempotency deduplication, and Zendesk ticket routing."""
from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Any


def compute_shopify_hmac_base64(secret: str, raw_body: bytes) -> str:
    """Compute base64 HMAC-SHA256 digest matching X-Shopify-Hmac-Sha256."""
    if not secret:
        raise ValueError("Shopify webhook secret is required.")
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_shopify_hmac(secret: str, raw_body: bytes, header_hmac: str) -> bool:
    """Verify Shopify webhook HMAC using constant-time comparison."""
    if not header_hmac:
        return False
    expected = compute_shopify_hmac_base64(secret, raw_body)
    return hmac.compare_digest(expected, header_hmac.strip())


def build_zendesk_ticket(
    topic: str,
    payload: dict[str, Any],
    vip_threshold_usd: float = 500.0,
) -> dict[str, Any]:
    """Map a Shopify order or refund payload into a Zendesk Tickets API payload."""
    clean_topic = topic.strip().lower()
    order_ref = payload.get("order_number") or payload.get("order_id") or payload.get("id")
    total_price = float(payload.get("total_price") or 0.0)
    customer = payload.get("customer") or {}
    requester_email = str(customer.get("email") or payload.get("email") or "ops@example.com")
    requester_name = f"{customer.get('first_name', '')} {customer.get('last_name', '')}".strip() or "Shopify Customer"

    tags = ["shopify", clean_topic.replace("/", "_")]
    priority = "normal"
    if clean_topic.startswith("refunds/"):
        priority = "high"
        tags.append("refund_triage")
        subject = f"[Shopify Refund] Order #{order_ref}"
    elif total_price >= vip_threshold_usd:
        priority = "high"
        tags.append("vip_order")
        subject = f"[Shopify VIP Order] #{order_ref} (${total_price:.2f})"
    else:
        subject = f"[Shopify Order] #{order_ref} (${total_price:.2f})"

    body = (
        f"Topic: {clean_topic}\n"
        f"Order Reference: #{order_ref}\n"
        f"Total Price: ${total_price:.2f} {payload.get('currency', 'USD')}\n"
        f"Customer: {requester_name} <{requester_email}>"
    )
    return {
        "ticket": {
            "subject": subject,
            "priority": priority,
            "tags": tags,
            "requester": {"name": requester_name, "email": requester_email},
            "comment": {"body": body},
        }
    }


class WebhookBridgeRouter:
    """Stateful deduplicating router for Shopify webhook deliveries."""

    def __init__(self, secret: str, vip_threshold_usd: float = 500.0) -> None:
        self.secret = secret
        self.vip_threshold_usd = vip_threshold_usd
        self.seen_webhook_ids: set[str] = set()

    def handle_event(
        self,
        webhook_id: str,
        topic: str,
        raw_body: bytes,
        header_hmac: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        if not verify_shopify_hmac(self.secret, raw_body, header_hmac):
            return {"status": "rejected", "reason": "invalid_hmac", "http_code": 401}
        if webhook_id in self.seen_webhook_ids:
            return {"status": "skipped", "reason": "duplicate_webhook_id", "http_code": 200}
        self.seen_webhook_ids.add(webhook_id)
        ticket = build_zendesk_ticket(topic, payload, vip_threshold_usd=self.vip_threshold_usd)
        return {"status": "dispatched", "http_code": 201, "zendesk_payload": ticket}
