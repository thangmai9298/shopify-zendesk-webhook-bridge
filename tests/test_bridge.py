"""Unit tests for Shopify to Zendesk webhook bridge."""
import json
import unittest

from src.bridge import WebhookBridgeRouter, build_zendesk_ticket, compute_shopify_hmac_base64


class TestShopifyZendeskBridge(unittest.TestCase):
    def test_hmac_verification_and_deduplication(self) -> None:
        secret = "shpss_secret_123"
        payload = {"id": 1001, "order_number": 4501, "total_price": "120.00", "email": "buyer@example.com"}
        raw = json.dumps(payload).encode("utf-8")
        hmac_hdr = compute_shopify_hmac_base64(secret, raw)

        router = WebhookBridgeRouter(secret=secret, vip_threshold_usd=500.0)
        bad = router.handle_event("wh-1", "orders/paid", raw, "wrong-hmac", payload)
        self.assertEqual(bad["http_code"], 401)

        first = router.handle_event("wh-1", "orders/paid", raw, hmac_hdr, payload)
        self.assertEqual(first["status"], "dispatched")
        self.assertEqual(first["zendesk_payload"]["ticket"]["priority"], "normal")

        dup = router.handle_event("wh-1", "orders/paid", raw, hmac_hdr, payload)
        self.assertEqual(dup["status"], "skipped")

    def test_vip_and_refund_escalation(self) -> None:
        vip = build_zendesk_ticket("orders/paid", {"order_number": 900, "total_price": "750.00"})
        self.assertEqual(vip["ticket"]["priority"], "high")
        self.assertIn("vip_order", vip["ticket"]["tags"])

        refund = build_zendesk_ticket("refunds/create", {"order_id": 900, "total_price": "45.00"})
        self.assertEqual(refund["ticket"]["priority"], "high")
        self.assertIn("refund_triage", refund["ticket"]["tags"])


if __name__ == "__main__":
    unittest.main()
