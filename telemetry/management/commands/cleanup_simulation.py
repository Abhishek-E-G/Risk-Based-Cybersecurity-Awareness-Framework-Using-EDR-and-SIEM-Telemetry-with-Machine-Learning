from django.core.management.base import BaseCommand
from telemetry.models import SecurityEvent, SimulationRun
from incidents.models import SecurityIncident

class Command(BaseCommand):
    help = "Safely removes ONLY designated synthetic simulation events and incidents. Never deletes live telemetry."

    def add_arguments(self, parser):
        parser.add_argument('--force', action='store_true', help='Bypass interactive confirmation prompt')

    def handle(self, *args, **options):
        sim_events_count = SecurityEvent.objects.filter(is_simulated=True).count()
        sim_incidents_count = SecurityIncident.objects.filter(is_simulated=True).count()
        sim_runs_count = SimulationRun.objects.count()

        if sim_events_count == 0 and sim_incidents_count == 0:
            self.stdout.write(self.style.WARNING("No simulated telemetry or incidents found to clean up."))
            return

        self.stdout.write(self.style.WARNING(
            f"Found:\n"
            f"  - {sim_events_count} simulated security events (is_simulated=True)\n"
            f"  - {sim_incidents_count} simulated incidents (is_simulated=True)\n"
            f"  - {sim_runs_count} simulation runs\n"
            f"LIVE TELEMETRY WILL NOT BE TOUCHED."
        ))

        if not options['force']:
            confirm = input("Are you sure you want to delete these simulation records? [y/N]: ").strip().lower()
            if confirm != 'y':
                self.stdout.write("Cleanup aborted.")
                return

        # Purge only simulated records
        SecurityIncident.objects.filter(is_simulated=True).delete()
        SecurityEvent.objects.filter(is_simulated=True).delete()
        SimulationRun.objects.all().delete()

        self.stdout.write(self.style.SUCCESS("Designated simulation telemetry cleaned up successfully."))

