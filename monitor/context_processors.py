"""Template context shared by all pages."""


def pending_account_requests(request):
    """Pending-request count for the nav badge, only for users who can approve requests."""
    user = getattr(request, 'user', None)
    if not (user and user.is_authenticated and user.has_perm('monitor.approve_accountrequest')):
        return {}
    from .models import AccountRequest
    return {'pending_account_requests': AccountRequest.objects.filter(status=AccountRequest.Status.PENDING).count()}
