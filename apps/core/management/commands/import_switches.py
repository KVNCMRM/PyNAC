from django.core.management.base import BaseCommand
from apps.core.utils import YAMLHandler


class Command(BaseCommand):
    help = 'Import switches and credentials from a YAML configuration file.'

    def add_arguments(self, parser):
        parser.add_argument(
            'yaml_file',
            type=str,
            help='Path to the YAML file (e.g., config/switches.yaml)',
        )

    def handle(self, *args, **options):
        path = options['yaml_file']
        self.stdout.write(self.style.NOTICE(f'Importing switches from: {path}'))

        count = YAMLHandler.import_switches(path)

        if count > 0:
            self.stdout.write(self.style.SUCCESS(f'✅ Successfully imported {count} new switch(es).'))
        else:
            self.stdout.write(self.style.WARNING('⚠️  No new switches were imported. Check file format or existing records.'))
