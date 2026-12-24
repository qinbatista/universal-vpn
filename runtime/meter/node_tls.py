"""Optional HTTPS transport for this container's private node API only."""
import asyncio
from pathlib import Path
import re
import ssl
import threading


def endpoint(host, app):
    """Only accept the provisioned origin and node API, even after a TLS handshake."""
    if not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)+', host):
        raise ValueError('Expected a DNS name')

    def handle(env, respond):
        name = env.get('HTTP_HOST', '').lower()
        if name not in (host, host + ':7007') or not env['PATH_INFO'].startswith('/universal-vpn/v1/'):
            respond('404 Not Found', [('Content-Length', '0'), ('Cache-Control', 'no-store')])
            return [b'']
        return app(env, respond)
    return handle


class Certificate:
    """Pick up an atomic certificate renewal on the next connection."""
    def __init__(self, host, folder):
        self.host = host
        self.pair = [Path(folder) / (host + ext) for ext in ('.crt', '.key')]
        self.stamp = None
        self.context = self.current()

    def choose(self, sock, server_name, original):
        if (server_name or '').lower() != self.host:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        sock.context = self.current()
        return None

    def current(self):
        try:
            stamp = tuple((s.st_ino, s.st_mtime_ns) for s in (p.stat() for p in self.pair))
            if stamp != self.stamp:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.load_cert_chain(*self.pair)
                context.set_alpn_protocols(['http/1.1'])
                context.sni_callback = self.choose
                self.context, self.stamp = context, stamp
        except OSError:
            # A partially installed pair must never switch us to clear text.
            if self.stamp is None:
                raise
        return self.context


async def forward(reader, writer):
    while chunk := await asyncio.wait_for(reader.read(32768), 65):
        writer.write(chunk)
        await asyncio.wait_for(writer.drain(), 10)


async def listen(cert, sock, worker):
    sessions = set()

    async def incoming(reader, writer):
        if len(sessions) >= 32:
            writer.close()
            return
        task = asyncio.current_task()
        sessions.add(task)
        local = None
        work = []
        try:
            inbound, local = await asyncio.wait_for(asyncio.open_unix_connection(sock), 3)
            work = [asyncio.create_task(forward(reader, local)),
                    asyncio.create_task(forward(inbound, writer))]
            await asyncio.wait(work, timeout=120, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, TimeoutError):
            pass
        finally:
            for item in work:
                item.cancel()
            await asyncio.gather(*work, return_exceptions=True)
            if local:
                local.close()
            writer.close()
            sessions.discard(task)

    async with await asyncio.start_server(incoming, '0.0.0.0', 7007, ssl=cert.context,
                                          ssl_handshake_timeout=5, backlog=32):
        while worker.is_alive():
            await asyncio.sleep(1)
    raise RuntimeError('Node backend stopped')


def serve_https(host, serve, app, sock, options):
    wrapped = endpoint(host, app)
    cert = Certificate(host, '/run/tls')
    worker = threading.Thread(target=serve, args=(wrapped,), kwargs=options, daemon=True)
    worker.start()
    asyncio.run(listen(cert, sock, worker))
