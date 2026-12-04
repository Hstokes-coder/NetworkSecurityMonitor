"""Create or update the dedicated MCP agent account.

The account has an unusable password (it can never sign in to the web UI)
and is placed in the Analyst role: it can read findings, check IP reputation
and change finding status, but cannot confirm attacks or delete anything.
"""

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.management.base import BaseCommand

from monitor.roles import ANALYST, ROLE_PERMISSIONS


class Command(BaseCommand):
    help = 'Create the MCP agent account (Analyst role, no password).'

    def add_arguments(self, parser):
        parser.add_argument('--role', choices=list(ROLE_PERMISSIONS), default=ANALYST)

    def handle(self, *args, role, **options):
        username = settings.MCP_AGENT_USERNAME
        user, created = get_user_model().objects.get_or_create(
            username=username, defaults={'first_name': 'MCP', 'last_name': 'Agent'})
        user.set_unusable_password()
        user.is_active, user.is_staff, user.is_superuser = True, False, False
        user.save()
        user.groups.set([Group.objects.get(name=role)])
        self.stdout.write(self.style.SUCCESS(
            f'{"Created" if created else "Updated"} agent account "{username}" with role {role} (no password).'))
