"""Import CSV network logs from the command line and run detection.

    python manage.py import_logs sample_data/lab_network_logs.csv
"""

from pathlib import Path

from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management.base import BaseCommand, CommandError

from monitor.parsers import LogImportError, import_log_csv


class Command(BaseCommand):
    help = 'Import one or more CSV network log files (authorized lab data only) and run detection rules.'

    def add_arguments(self, parser):
        parser.add_argument('paths', nargs='+', type=Path)
        parser.add_argument('--no-detect', action='store_true', help='Import events without running detection.')

    def handle(self, *args, paths, no_detect, **options):
        for path in paths:
            if not path.is_file():
                raise CommandError(f'File not found: {path}')
            upload_file = SimpleUploadedFile(path.name, path.read_bytes())
            try:
                upload = import_log_csv(upload_file, detect=not no_detect)
            except LogImportError as exc:
                self.stderr.write(self.style.ERROR(f'{path.name}: {exc}'))
                continue
            self.stdout.write(self.style.SUCCESS(
                f'{path.name}: {upload.get_status_display()} - imported {upload.imported_rows}, '
                f'rejected {upload.rejected_rows}, findings {upload.findings.count()}'))
            for error in upload.errors[:10]:
                self.stdout.write(f'  {error}')
