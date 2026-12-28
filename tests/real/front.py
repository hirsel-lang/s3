#!/usr/bin/env python3
"""TLS front for the real-endpoint interop run.

The front terminates TLS for the consumer, refuses a handshake without the
expected SNI name, and splices each request to the upstream (Toxiproxy, then
the S3 server). Response bytes travel back unparsed, so the client sees the
server's own framing. Requests are parsed only to log them and to match the
fault rules. A `redirect` or `throttle` rule answers the request itself and
never forwards it. A `cut-reply` rule forwards the request after arming a
Toxiproxy `limit_data` toxic, so the server acts on it but its reply is cut;
the toxic is removed before the client can connect again.
"""

import argparse
import asyncio
import json
import ssl
import time
import urllib.request

CUT_BYTES = 40

REDIRECT_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<Error><Code>TemporaryRedirect</Code>"
    "<Message>Please re-send this request to the specified temporary endpoint. "
    "Continue to use the original request endpoint for future requests.</Message>"
    "<Endpoint>elsewhere.interop.localhost</Endpoint></Error>"
)
SLOW_DOWN_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<Error><Code>SlowDown</Code><Message>Please reduce your request rate.</Message></Error>"
)


def reply(action, path):
    if action == "redirect":
        status, body = "307 Temporary Redirect", REDIRECT_XML
        extra = f"Location: https://elsewhere.interop.localhost{path}\r\n"
    elif action in ("throttle-429", "throttle-503"):
        status = "429 Too Many Requests" if action == "throttle-429" else "503 Slow Down"
        body, extra = SLOW_DOWN_XML, "Retry-After: 1\r\n"
    else:
        raise ValueError(action)
    data = body.encode()
    head = (
        f"HTTP/1.1 {status}\r\n{extra}Content-Type: application/xml\r\n"
        f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n"
    )
    return head.encode() + data


class Front:
    def __init__(self, opts):
        self.opts = opts
        self.upstream = opts.upstream.rsplit(":", 1)
        with open(opts.faults) as f:
            self.rules = json.load(f)
        self.log = open(opts.log, "a", buffering=1)
        self.names = {}
        self.connections = 0
        self.armed = False
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(opts.cert, opts.key)
        context.sni_callback = self.sni
        self.context = context

    def sni(self, obj, name, _context):
        if name != self.opts.name:
            self.record({"event": "sni-refused", "sni": name})
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        self.names[id(obj)] = name
        return None

    def record(self, entry):
        self.log.write(json.dumps(entry) + "\n")

    def toxic(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"{self.opts.toxiproxy}{path}", data=data, method=method,
                                         headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=10) as response:
            response.read()

    def fault(self, method, target):
        path, _, query = target.partition("?")
        for rule in self.rules:
            if rule["times"] <= 0 or rule["method"] != method or rule["path"] != path:
                continue
            if rule.get("query") is not None and rule["query"] not in query:
                continue
            rule["times"] -= 1
            return rule["action"], path
        return None, path

    async def serve(self, reader, writer):
        self.connections += 1
        number = self.connections
        obj = writer.get_extra_info("ssl_object")
        sni = self.names.pop(id(obj), None)
        upstream = None
        pump = None
        try:
            while True:
                try:
                    head = await reader.readuntil(b"\r\n\r\n")
                except (asyncio.IncompleteReadError, ConnectionError):
                    return
                lines = head.decode("latin-1").split("\r\n")
                method, target, _ = lines[0].split(" ", 2)
                fields = {}
                for text in lines[1:]:
                    if text:
                        name, _, value = text.partition(":")
                        fields[name.strip().lower()] = value.strip()
                length = int(fields.get("content-length", "0"))
                if "chunked" in fields.get("transfer-encoding", "").lower():
                    self.record({"event": "chunked-refused", "conn": number, "target": target})
                    return
                action, path = self.fault(method, target)
                self.record({
                    "event": "request", "conn": number, "sni": sni, "method": method,
                    "at": time.monotonic(),
                    "target": target, "range": fields.get("range"),
                    "if-match": fields.get("if-match"),
                    "if-none-match": fields.get("if-none-match"),
                    "length": length, "fault": action,
                })
                if action == "cut-reply":
                    # Every byte past CUT_BYTES of the server's reply is lost.
                    self.toxic("POST", "/proxies/s3/toxics", {
                        "name": "cut-reply", "type": "limit_data", "stream": "downstream",
                        "toxicity": 1.0, "attributes": {"bytes": CUT_BYTES}})
                    self.armed = True
                elif action is not None:
                    if length:
                        await reader.readexactly(length)
                    writer.write(reply(action, path))
                    await writer.drain()
                    return
                if upstream is None:
                    host, port = self.upstream
                    up_reader, upstream = await asyncio.open_connection(host, int(port))
                    pump = asyncio.ensure_future(self.splice(up_reader, writer))
                upstream.write(head)
                remaining = length
                while remaining:
                    chunk = await reader.read(min(remaining, 65536))
                    if not chunk:
                        return
                    upstream.write(chunk)
                    remaining -= len(chunk)
                await upstream.drain()
        finally:
            if pump is not None:
                pump.cancel()
            if upstream is not None:
                upstream.close()
            writer.close()

    async def splice(self, up_reader, writer):
        try:
            while True:
                chunk = await up_reader.read(65536)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        except (ConnectionError, asyncio.CancelledError):
            pass
        # The upstream closed (or a toxic cut it): drop the client without close_notify.
        if self.armed:
            self.toxic("DELETE", "/proxies/s3/toxics/cut-reply")
            self.armed = False
            self.record({"event": "cut"})
        transport = writer.transport
        if not transport.is_closing():
            transport.abort()


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--faults", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--ready", required=True)
    parser.add_argument("--toxiproxy", required=True)
    opts = parser.parse_args()
    front = Front(opts)
    servers = [
        await asyncio.start_server(front.serve, host, opts.port, ssl=front.context)
        for host in ("127.0.0.1", "::1")
    ]
    with open(opts.ready, "w") as f:
        f.write("ready\n")
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
