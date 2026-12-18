"""In-process HTTP client for tests that does not open loopback sockets.

Keeping each call in a short-lived asyncio loop also avoids the AnyIO portal
thread used by Starlette TestClient, which is not reliable on the project's
Python 3.14 host environment.
"""
import asyncio

import httpx


class ASGIClient:
    def __init__(self, app):
        self.app = app

    def request(self, method, path, **kwargs):
        async def send():
            transport = httpx.ASGITransport(app=self.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                return await client.request(method, path, **kwargs)
        return asyncio.run(send())

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path, **kwargs):
        return self.request("POST", path, **kwargs)
