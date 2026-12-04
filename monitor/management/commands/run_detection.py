"""Re-run detection rules over existing uploads (safe to repeat; no duplicates are created)."""

from django.core.management.base import BaseCommand

from monitor.detection import run_detection
from monitor.models import LogUpload


class Command(BaseCommand):
    help = 'Run detection rules over all uploads, or over the given upload IDs.'

    def add_arguments(self, parser):
        parser.add_argument('upload_ids', nargs='*', type=int)

    def handle(self, *args, upload_ids, **options):
        uploads = LogUpload.objects.all()
        if upload_ids:
            uploads = uploads.filter(pk__in=upload_ids)
        for upload in uploads:
            created = run_detection(upload)
            self.stdout.write(f'Upload {upload.pk} ({upload.original_filename}): {len(created)} new finding(s)')
