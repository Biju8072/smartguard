from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from safety_api.services import seed_platform_demo_data


class Command(BaseCommand):
    help = 'Seed development-only demo organisations, accounts, zones, incidents, and map markers.'

    def handle(self, *args, **options):
        if not settings.DEBUG:
            raise CommandError('seed_dev is restricted to development environments (DEBUG=True).')
        orgs = seed_platform_demo_data()
        self.stdout.write(self.style.SUCCESS(
            f"Seeded development data for {len(orgs)} organisations: {', '.join(sorted(orgs.keys()))}"
        ))
        self.stdout.write(
            "Dev Accounts -> student / Student@2026 | security / SmartGuard@2026 | "
            "karunya_admin / Admin@2026 | psg_student / Student@2026 | psg_security / Security@2026 | "
            "superadmin / SuperAdmin@2026"
        )
