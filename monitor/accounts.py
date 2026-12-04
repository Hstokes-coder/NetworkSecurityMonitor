"""Self-service account requests and administrator approval.

Security rules enforced here (the single code path for approvals):
- Requested accounts are created inactive, never staff/superuser, with no
  groups or individual permissions.
- Approval assigns exactly one role from APPROVABLE_ROLES (Viewer, Analyst).
  Lead Analyst and administrator rights are never granted through this flow.
- Only pending requests can be decided; every decision records the reviewer,
  time, role and note.
"""

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.db import transaction
from django.utils import timezone

from .models import AccountRequest
from .roles import ANALYST, VIEWER

APPROVABLE_ROLES = (VIEWER, ANALYST)


class AccountRequestError(ValueError):
    """The decision is not allowed; the message is safe to show to administrators."""


def create_request(*, username, email, password, first_name='', last_name='', reason='', ip=None):
    """Create an inactive, role-less user and its pending AccountRequest atomically."""
    User = get_user_model()
    with transaction.atomic():
        user = User(username=username, email=email, first_name=first_name, last_name=last_name,
                    is_active=False, is_staff=False, is_superuser=False)
        user.set_password(password)
        user.save()
        return AccountRequest.objects.create(user=user, reason=reason, requester_ip=ip)


def _lock_pending(request_id):
    req = AccountRequest.objects.select_for_update().select_related('user').filter(pk=request_id).first()
    if req is None:
        raise AccountRequestError('Account request not found.')
    if req.status != AccountRequest.Status.PENDING:
        raise AccountRequestError(f'This request was already {req.get_status_display().lower()}.')
    return req


def approve(request_id, *, reviewer, role, note=''):
    if role not in APPROVABLE_ROLES:
        raise AccountRequestError(f'Role must be one of: {", ".join(APPROVABLE_ROLES)}.')
    with transaction.atomic():
        req = _lock_pending(request_id)
        user = req.user
        user.is_active = True
        user.is_staff = False          # never granted through this flow
        user.is_superuser = False
        user.save(update_fields=['is_active', 'is_staff', 'is_superuser'])
        user.user_permissions.clear()
        user.groups.set([Group.objects.get(name=role)])
        req.status = AccountRequest.Status.APPROVED
        req.assigned_role = role
        req.reviewed_by, req.reviewed_at, req.review_note = reviewer, timezone.now(), note
        req.save()
    return req


def reject(request_id, *, reviewer, note=''):
    with transaction.atomic():
        req = _lock_pending(request_id)
        user = req.user
        user.is_active = False
        user.save(update_fields=['is_active'])
        user.groups.clear()
        req.status = AccountRequest.Status.REJECTED
        req.reviewed_by, req.reviewed_at, req.review_note = reviewer, timezone.now(), note
        req.save()
    return req
