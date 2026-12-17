import asyncio
import os
import unittest
from unittest.mock import patch

import httpx

import backend.main as main


class PublicModeTests(unittest.TestCase):
    def request(self, method="GET", path="/api/config", *, headers=None, content=None, json=None):
        async def run():
            transport = httpx.ASGITransport(app=main.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                return await client.request(method, path, headers=headers, content=content, json=json)

        return asyncio.run(run())

    def setUp(self):
        main._public_rate_windows.clear()

    def test_public_mode_allows_api_without_token_and_does_not_disclose_secrets(self):
        with patch.dict(os.environ, {
            "PUBLIC_DEMO_MODE": "true",
            "APP_ACCESS_TOKEN": "test-workspace-token",
            "GROQ_API_KEY": "groq-secret-sentinel",
            "HINDSIGHT_API_KEY": "hindsight-secret-sentinel",
            "HINDSIGHT_BANK_ID": "private-bank-sentinel",
        }, clear=False):
            health = self.request(path="/api/health")
            config = self.request(path="/api/config")

        self.assertEqual(health.status_code, 200)
        self.assertTrue(health.json()["public_demo_mode"])
        self.assertEqual(config.status_code, 200)
        response_text = health.text + config.text
        for secret in ("test-workspace-token", "groq-secret-sentinel", "hindsight-secret-sentinel", "private-bank-sentinel"):
            self.assertNotIn(secret, response_text)

    def test_public_frontend_and_mode_bootstrap_are_uncached(self):
        with patch.dict(os.environ, {"PUBLIC_DEMO_MODE": "true"}, clear=False):
            page = self.request(path="/")
            health = self.request(path="/api/health")

        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.headers.get("Cache-Control"), "no-store")
        self.assertIn("/static/script.js?v=public-mode-2", page.text)
        self.assertEqual(health.headers.get("Cache-Control"), "no-store")
        self.assertTrue(health.json()["public_demo_mode"])

    def test_private_mode_requires_workspace_token_but_keeps_health_public(self):
        with patch.dict(os.environ, {"PUBLIC_DEMO_MODE": "false", "APP_ACCESS_TOKEN": "test-workspace-token"}, clear=False):
            health = self.request(path="/api/health")
            denied = self.request(path="/api/config")
            allowed = self.request(path="/api/config", headers={"Authorization": "Bearer test-workspace-token"})

        self.assertEqual(health.status_code, 200)
        self.assertFalse(health.json()["public_demo_mode"])
        self.assertEqual(denied.status_code, 401)
        self.assertEqual(allowed.status_code, 200)

    def test_private_mode_fails_closed_when_token_is_unset(self):
        with patch.dict(os.environ, {"PUBLIC_DEMO_MODE": "false"}, clear=False):
            with patch.dict(os.environ):
                os.environ.pop("APP_ACCESS_TOKEN", None)
                response = self.request(path="/api/config")
        self.assertEqual(response.status_code, 503)

    def test_oversized_api_body_is_rejected_before_endpoint_processing(self):
        with patch.dict(os.environ, {"PUBLIC_DEMO_MODE": "true"}, clear=False):
            response = self.request("POST", "/api/incidents/analyze", content=b"x" * (main.MAX_API_BODY_BYTES + 1))
        self.assertEqual(response.status_code, 413)

    def test_log_length_validation_rejects_payload_over_model_limit(self):
        with patch.dict(os.environ, {"PUBLIC_DEMO_MODE": "true"}, clear=False):
            response = self.request("POST", "/api/incidents/analyze", json={"logs": "x" * 150_001})
        self.assertEqual(response.status_code, 422)

    def test_public_api_rate_limit_returns_429(self):
        with patch.dict(os.environ, {"PUBLIC_DEMO_MODE": "true"}, clear=False):
            with patch.object(main, "PUBLIC_API_REQUEST_LIMIT", 1):
                first = self.request(path="/api/config")
                limited = self.request(path="/api/config")
        self.assertEqual(first.status_code, 200)
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.headers.get("Retry-After"), str(main.PUBLIC_RATE_WINDOW_SECONDS))


if __name__ == "__main__":
    unittest.main()
