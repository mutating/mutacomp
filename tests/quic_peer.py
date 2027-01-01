"""Loopback QUIC server shared by channel and plugin tests."""

import asyncio
import base64
import threading
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone

from aioquic.asyncio.server import serve
from aioquic.quic.configuration import QuicConfiguration
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID


def identity():
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'isolate.local')])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder().issuer_name(subject).subject_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('isolate.local')]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, certificate


@contextmanager
def serve_peer(exchange):
    """Offer a fresh endpoint and keep its loop alive through deferred UDP close."""
    config = QuicConfiguration(is_client=False, alpn_protocols=['mc/1'])
    config.private_key, config.certificate = identity()
    certificate = base64.b64encode(config.certificate.public_bytes(Encoding.DER)).decode()
    streams = set()

    def stream(reader, writer):
        task = asyncio.create_task(exchange(reader, writer))
        streams.add(task)
        task.add_done_callback(streams.discard)

    async def shutdown():
        server.close()
        for task in streams:
            task.cancel()
        await asyncio.gather(*streams, return_exceptions=True)

    with closing(asyncio.new_event_loop()) as loop:
        server = loop.run_until_complete(serve('127.0.0.1', 0, configuration=config, stream_handler=stream))
        port = server._transport.get_extra_info('sockname')[1]
        worker = threading.Thread(target=loop.run_forever, daemon=True)
        worker.start()
        try:
            yield [f'127.0.0.1:{port}'], certificate
        finally:
            loop.call_soon_threadsafe(loop.stop)
            worker.join()
            loop.run_until_complete(shutdown())
