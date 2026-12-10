#!/usr/bin/env python3
"""Fake LLM SSE endpoint for the AI streaming bench.

GET /sse?n=<tokens>&ms=<interval>&size=<bytes> answers with HTTP/1.1 chunked
SSE: the headers and the first event right away, then one event every
`ms` milliseconds. Each event carries the server's send time in ms since the
first event, so the client can measure delay variation without synced clocks.

Usage: sse_server.py <port> [bind]
"""
import asyncio
import socket
import sys
import time
from urllib.parse import parse_qs, urlsplit


async def handle(reader, writer):
    sock = writer.get_extra_info("socket")
    if sock is not None:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            line = head.split(b"\r\n", 1)[0].decode("latin-1")
            parts = line.split(" ")
            if len(parts) < 2:
                return
            url = urlsplit(parts[1])
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            n = int(q.get("n", "50"))
            ms = float(q.get("ms", "20"))
            size = int(q.get("size", "160"))
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                b"Cache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n"
            )
            t0 = time.monotonic()
            for i in range(n):
                due = t0 + i * ms / 1000.0
                delay = due - time.monotonic()
                if delay > 0:
                    await asyncio.sleep(delay)
                sent = (time.monotonic() - t0) * 1000.0
                body = f'data: {{"i":{i},"t":{sent:.3f},"p":"'.encode()
                body += b"x" * max(0, size - len(body) - 4) + b'"}\n\n'
                writer.write(b"%x\r\n%s\r\n" % (len(body), body))
                await writer.drain()
            done = b"data: [DONE]\n\n"
            writer.write(b"%x\r\n%s\r\n0\r\n\r\n" % (len(done), done))
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


async def main():
    port = int(sys.argv[1])
    bind = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
    server = await asyncio.start_server(handle, bind, port)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
