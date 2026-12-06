import py_vapid
from cryptography.hazmat.primitives import serialization
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = 'Generate a fresh VAPID key pair for Web Push environment variables (never commit private keys).'

    def handle(self, *args, **options):
        vapid = py_vapid.Vapid()
        vapid.generate_keys()
        raw_public = vapid.public_key.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        raw_private = vapid.private_key.private_numbers().private_value.to_bytes(32, 'big')
        public_key = py_vapid.b64urlencode(raw_public)
        private_key = py_vapid.b64urlencode(raw_private)

        self.stdout.write('# Copy these into Railway / production environment variables:')
        self.stdout.write(f'VAPID_PUBLIC_KEY={public_key}')
        self.stdout.write(f'VAPID_PRIVATE_KEY={private_key}')
        self.stdout.write('VAPID_CLAIM_EMAIL=mailto:alerts@example.com')
