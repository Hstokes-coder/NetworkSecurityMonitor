"""Role-based access control: groups and the permissions each role grants.

Viewer        read-only: dashboard, log uploads, findings, evidence, cached IP reputation, reports
Analyst       Viewer + upload logs + change finding status (incl. false positive)
              + run AbuseIPDB lookups (uses the daily API quota) + save reports
Lead Analyst  Analyst + confirm findings as attacks (custom permission)

Groups are created or updated after every `migrate` (see MonitorConfig.ready),
so the role definitions in this file are the single source of truth.
Assign users to a group in the Django admin.
"""

VIEWER = 'Viewer'
ANALYST = 'Analyst'
LEAD_ANALYST = 'Lead Analyst'

VIEW_PERMS = ['view_logupload', 'view_networkevent', 'view_finding', 'view_findingstatuschange',
              'view_ipreputation', 'view_securityreport']
ANALYST_PERMS = VIEW_PERMS + ['add_logupload', 'change_finding', 'check_ipreputation', 'add_securityreport']
LEAD_PERMS = ANALYST_PERMS + ['confirm_attack']

ROLE_PERMISSIONS = {
    VIEWER: VIEW_PERMS,
    ANALYST: ANALYST_PERMS,
    LEAD_ANALYST: LEAD_PERMS,
}


def sync_roles(**kwargs):
    """post_migrate handler: make each group's permissions exactly match ROLE_PERMISSIONS."""
    from django.contrib.auth.models import Group, Permission

    for role, codenames in ROLE_PERMISSIONS.items():
        group, _ = Group.objects.get_or_create(name=role)
        perms = Permission.objects.filter(content_type__app_label='monitor', codename__in=codenames)
        missing = set(codenames) - set(perms.values_list('codename', flat=True))
        if missing:  # permissions not created yet (first migrate of a fresh DB); retry on next run
            continue
        group.permissions.set(perms)
