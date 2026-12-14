from django.core.management.base import BaseCommand
from telemetry.services.simulator import ScenarioGenerator

class Command(BaseCommand):
    help = "Generate controlled, reproducible research security scenarios (Scenarios 1-7 or all)."

    def add_arguments(self, parser):
        parser.add_argument(
            '--scenario',
            type=str,
            default='combined_sequence',
            help='Scenario to run: normal, repeated_login_failures, suspicious_url, download_and_process, unusual_login_context, combined_sequence, benign_anomaly, or all'
        )
        parser.add_argument('--user', type=str, default='alice_research', help='Target username')
        parser.add_argument('--host', type=str, default='SEC-LAB-WS01', help='Target workstation hostname')
        parser.add_argument('--seed', type=int, default=42, help='Random seed')

    def handle(self, *args, **options):
        scenario = options['scenario']
        target_user = options['user']
        target_host = options['host']
        seed = options['seed']

        if scenario == 'all':
            scenarios = [
                'normal', 'repeated_login_failures', 'suspicious_url',
                'download_and_process', 'unusual_login_context',
                'combined_sequence', 'benign_anomaly'
            ]
            self.stdout.write(self.style.NOTICE(f"Executing full research scenario suite ({len(scenarios)} scenarios)..."))
            for s in scenarios:
                res = ScenarioGenerator.run_scenario(s, target_username=target_user, target_hostname=target_host, random_seed=seed)
                self.stdout.write(f"  [+] Scenario '{s}': {res['events_generated']} events -> {res['incidents_correlated']} incidents.")
            self.stdout.write(self.style.SUCCESS("All research scenarios executed and correlated successfully!"))
        else:
            self.stdout.write(self.style.NOTICE(f"Executing research scenario '{scenario}' for user {target_user}..."))
            res = ScenarioGenerator.run_scenario(scenario, target_username=target_user, target_hostname=target_host, random_seed=seed)
            if res.get('success'):
                self.stdout.write(self.style.SUCCESS(
                    f"Scenario '{scenario}' complete!\n"
                    f"Events generated: {res['events_generated']}\n"
                    f"Incidents correlated/updated: {res['incidents_correlated']}\n"
                    f"Run ID: {res['simulation_run_id']}"
                ))
            else:
                self.stdout.write(self.style.ERROR(f"Error: {res.get('error')}"))

