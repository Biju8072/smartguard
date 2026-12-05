import time
from django.core.management.base import BaseCommand
from safety_api.escalation import run_sos_escalation_cycle


class Command(BaseCommand):
    help = 'Run unacknowledged SOS re-alert cycle every 2 minutes up to 3 rounds (one-shot or --loop).'

    def add_arguments(self, parser):
        parser.add_argument('--loop', action='store_true', help='Continuously poll every --interval seconds.')
        parser.add_argument('--interval', type=int, default=30, help='Polling interval in seconds when --loop is set.')

    def handle(self, *args, **options):
        if options['loop']:
            self.stdout.write(self.style.SUCCESS(f"Starting SOS re-alert worker (interval={options['interval']}s)..."))
            while True:
                res = run_sos_escalation_cycle()
                if res.get('realerted'):
                    self.stdout.write(f"Re-alerted: {res}")
                time.sleep(options['interval'])
        else:
            res = run_sos_escalation_cycle()
            self.stdout.write(self.style.SUCCESS(f"Re-alert check complete: {res}"))
