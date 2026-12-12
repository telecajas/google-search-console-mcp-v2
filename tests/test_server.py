"""Offline regression tests. No Google account, server port or production database needed."""
import asyncio
import csv
import io
import json
import tempfile
import threading
import unittest
from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from google.oauth2.credentials import Credentials

import gsc_server_remote as server


class ServerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.enterContext(patch.object(server, "DATABASE_PATH", str(Path(directory.name) / "fake.db")))
        server.init_database()
        for user in ("alice", "bob"):
            server.save_user(user, f"{user}@example.test", {})

    async def test_report_period_and_schema(self):
        tools = {t.name: t for t in await server.mcp.list_tools()}
        self.assertEqual(len(tools), 12)
        self.assertEqual(tools["get_top_pages"].inputSchema["required"], ["site_url"])
        service = Mock()
        query = service.searchanalytics().query
        query.return_value.execute.return_value = {}
        token = server._current_user_id.set("alice")
        try:
            with patch.object(server, "get_gsc_service_for_user", return_value=service):
                await server.get_top_pages("example", days=1, limit=9)
                args = query.call_args.kwargs["body"]
                self.assertEqual(args["startDate"], args["endDate"])
                self.assertEqual(args["dimensions"], ["page"])
                self.assertEqual(args["rowLimit"], 9)
                self.assertNotIn("orderBy", args)
                await server.get_country_breakdown("example")
                args = query.call_args.kwargs["body"]
                self.assertEqual(date.fromisoformat(args["endDate"]) - date.fromisoformat(args["startDate"]),
                                 timedelta(days=27))
                self.assertNotIn("orderBy", args)
        finally:
            server._current_user_id.reset(token)

    async def test_invalid_queries_avoid_google(self):
        with patch.object(server, "get_gsc_service_for_user") as build:
            self.assertIn("day", await server.get_device_comparison("example", days=0))
            self.assertIn("rows", await server.get_top_pages("example", limit=0))
            self.assertIn("dimensions", await server.get_search_analytics("example", dimensions="page,"))
            self.assertIn("csv", await server.export_analytics("example", format="xml"))
            build.assert_not_called()

    async def test_csv_and_json_roundtrip(self):
        value = 'cajas, "cartón"\r\nreciclado'
        rows = [{"keys": [value], "ctr": 0.1234}]
        with patch.object(server, "query_report", return_value={"rows": rows}):
            output = await server.export_analytics("example")
            reader = csv.reader(io.StringIO(output.removeprefix("```csv\n").removesuffix("```")))
            self.assertEqual(list(reader)[1], [value, "0", "0", "12.34", "0.0"])
            output = await server.export_analytics("example", format="json")
            self.assertEqual(json.loads(output.removeprefix("```json\n").removesuffix("\n```"))[0]["query"], value)

    async def test_workers_are_concurrent_and_keep_user_context(self):
        barrier = threading.Barrier(2, timeout=3)

        def fake_service(user):
            barrier.wait()
            fake = Mock()
            fake.sites().list().execute.return_value = {"siteEntry": [{"siteUrl": user}]}
            return fake

        async def run(user):
            token = server._current_user_id.set(user)
            try:
                return await server.list_properties()
            finally:
                server._current_user_id.reset(token)

        with patch.object(server, "get_gsc_service_for_user", side_effect=fake_service):
            first, second = await asyncio.gather(run("alice"), run("bob"))
        self.assertIn("alice", first)
        self.assertNotIn("bob", first)
        self.assertIn("bob", second)
        self.assertNotIn("alice", second)

    async def test_private_errors_are_not_echoed(self):
        with patch.object(server, "query_report", side_effect=ValueError("private-debug-value")):
            result = await server.get_top_pages("example")
            self.assertIn("Error", result)
            self.assertNotIn("private-debug-value", result)
        response = server.oauth_callback(None, error="private-debug-value")
        self.assertEqual(response.status_code, 400)
        self.assertNotIn(b"private-debug-value", response.body)

    async def test_oauth_success_is_private_and_refresh_preserves_revocation(self):
        server.save_oauth_state("fake-state")
        creds = Credentials(
            "token", refresh_token="refresh", token_uri="https://example.test", client_id="id",
            client_secret="secret", expiry=datetime(2001, 1, 1),
        )
        with (patch.object(server, "get_oauth_flow") as flow, patch.object(server, "build") as build,
              patch.object(server.secrets, "token_urlsafe", return_value="sample")):
            flow.return_value.credentials = creds
            build.return_value.userinfo().get().execute.return_value = {"email": "<abc>@example.test"}
            response = server.oauth_callback(None, code="fake", state="fake-state")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn(b"&lt;abc&gt;", response.body)
        self.assertIn(b'data-copy="config"', response.body)
        self.assertFalse(server.verify_oauth_state("fake-state"))
        self.assertEqual(server.get_user("sample")["credentials"]["expiry"], creds.expiry.isoformat())
        with patch.object(Credentials, "refresh", side_effect=lambda _: server.delete_user("sample")):
            with self.assertRaises(server.HTTPException):
                server.get_user_credentials("sample")
        self.assertFalse(server.is_active("sample"))

    async def test_mcp_sessions_coexist_and_clean_up(self):
        # Exercise the actual ASGI app, SSE transport and JSON-RPC handshakes in memory.
        async with sse("alice") as first, sse("bob") as second:
            async with sse("alice") as third:
                self.assertEqual(server._user_sse_transports["alice"].connections, 2)
                for session in (first, second, third):
                    result = await session("initialize", {
                        "protocolVersion": "2025-03-26", "capabilities": {},
                        "clientInfo": {"name": "fixture", "version": "1"},
                    })
                    self.assertIn("serverInfo", result)
                    await session("notifications/initialized", {}, notify=True)
            self.assertEqual(server._user_sse_transports["alice"].connections, 1)
            with patch.object(server, "get_gsc_service_for_user") as service:
                service.return_value.sites().list().execute.return_value = {"siteEntry": []}
                for session, user in ((first, "alice"), (second, "bob")):
                    result = await session("tools/call", {"name": "list_properties", "arguments": {}})
                    self.assertIn("No Search Console", result["content"][0]["text"])
                    service.assert_called_with(user)
            server.delete_user("alice")
            with self.assertRaises(server.HTTPException):
                await server.mcp_messages_endpoint("alice")
        self.assertEqual(server._user_sse_transports, {})


def scope(method, url):
    parsed = urlsplit(url)
    return {
        "type": "http", "method": method, "path": parsed.path, "query_string": parsed.query.encode(),
        "headers": [(b"content-type", b"application/json")], "scheme": "http", "http_version": "1.1",
    }


@asynccontextmanager
async def sse(user):
    inbox, outbox = asyncio.Queue(), asyncio.Queue()
    connection = asyncio.create_task(server.app(scope("GET", f"/mcp/{user}/sse"), inbox.get, outbox.put))

    async def data():
        message = await asyncio.wait_for(outbox.get(), timeout=3)
        return message["body"].decode().split("data: ", 1)[1].strip()

    async def submit(method, params, notify=False):
        request = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            request["id"] = 1
        incoming, outgoing = asyncio.Queue(), asyncio.Queue()
        incoming.put_nowait({"type": "http.request", "body": json.dumps(request).encode()})
        await asyncio.wait_for(server.app(scope("POST", url), incoming.get, outgoing.put), timeout=3)
        assert outgoing.get_nowait()["status"] == 202
        assert outgoing.get_nowait()["body"] == b"Accepted"
        assert outgoing.empty()
        if not notify:
            return json.loads(await data())["result"]

    try:
        assert (await asyncio.wait_for(outbox.get(), timeout=3))["status"] == 200
        url = await data()
        yield submit
    finally:
        inbox.put_nowait({"type": "http.disconnect"})
        await asyncio.wait_for(connection, timeout=3)
