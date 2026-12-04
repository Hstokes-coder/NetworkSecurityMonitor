"""Views for the Network Security Monitor.

Authentication: every view requires login (LoginRequiredMiddleware).
Authorization: each view also checks a model permission; see monitor/roles.py.
"""

from datetime import date

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import permission_required
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from .forms import FindingStatusForm, FindingVerdictForm, LogUploadForm
from .models import Finding, LogUpload, NetworkEvent
from .parsers import LogImportError, import_log_csv

OPEN_Q = ~Q(status__in=Finding.CLOSED_STATUSES)
EVENTS_SHOWN_ON_DETAIL = 200


def require_perm(perm):
    """Logged-in users without the permission get 403 (not a login redirect loop)."""
    return permission_required(perm, raise_exception=True)


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@require_perm('monitor.view_finding')
def dashboard(request):
    open_findings = Finding.objects.filter(OPEN_Q)
    by_risk = dict(open_findings.values_list('risk_level').annotate(n=Count('id')))
    context = {
        'stats': [
            {'label': 'Log Events Ingested', 'value': NetworkEvent.objects.count(), 'tone': 'info'},
            {'label': 'Open Findings', 'value': open_findings.count(), 'tone': 'warn'},
            {'label': 'Open Critical / High', 'tone': 'danger',
             'value': open_findings.filter(risk_level__gte=Finding.Risk.HIGH).count()},
            {'label': 'Confirmed Attacks', 'tone': 'ok',
             'value': Finding.objects.filter(verdict=Finding.Verdict.CONFIRMED).count()},
        ],
        'risk_breakdown': [
            {'level': label, 'value': value, 'count': by_risk.get(value, 0)}
            for value, label in sorted(Finding.Risk.choices, reverse=True)
        ],
        'recent_findings': open_findings.order_by('-created_at', '-risk_level')[:6],
        'recent_uploads': LogUpload.objects.all()[:5] if request.user.has_perm('monitor.view_logupload') else None,
    }
    return render(request, 'monitor/dashboard.html', context)


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

def _valid(value, choices):
    return value if value in {str(v) for v, _ in choices} else ''


def _parse_date(value):
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        return None


@require_perm('monitor.view_finding')
def findings(request):
    get = request.GET
    filters = {
        'risk': _valid(get.get('risk', ''), Finding.Risk.choices),
        'status': _valid(get.get('status', ''), Finding.Status.choices + [('active', '')]),
        'verdict': _valid(get.get('verdict', ''), Finding.Verdict.choices),
        'rule': _valid(get.get('rule', ''), Finding.Rule.choices),
        'q': get.get('q', '').strip()[:45],
        'date_from': _parse_date(get.get('date_from')),
        'date_to': _parse_date(get.get('date_to')),
    }
    qs = Finding.objects.all()
    if filters['risk']:
        qs = qs.filter(risk_level=int(filters['risk']))
    if filters['status'] == 'active':
        qs = qs.filter(OPEN_Q)
    elif filters['status']:
        qs = qs.filter(status=filters['status'])
    if filters['verdict']:
        qs = qs.filter(verdict=filters['verdict'])
    if filters['rule']:
        qs = qs.filter(rule=filters['rule'])
    if filters['q']:
        qs = qs.filter(Q(source_ip__startswith=filters['q']) | Q(destination_ip__startswith=filters['q'])
                       | Q(title__icontains=filters['q']))
    # Date range matches findings whose activity overlaps the selected days (UTC).
    if filters['date_from']:
        qs = qs.filter(last_seen__date__gte=filters['date_from'])
    if filters['date_to']:
        qs = qs.filter(first_seen__date__lte=filters['date_to'])

    page = Paginator(qs, 25).get_page(get.get('page'))
    query = get.copy()
    query.pop('page', None)
    return render(request, 'monitor/findings.html', {
        'page': page, 'filters': filters, 'querystring': query.urlencode(),
        'risk_choices': sorted(Finding.Risk.choices, reverse=True),
        'status_choices': Finding.Status.choices, 'verdict_choices': Finding.Verdict.choices,
        'rule_choices': [c for c in Finding.Rule.choices if c[0] != Finding.Rule.MANUAL],
    })


def _detail_context(request, finding, status_form=None, verdict_form=None):
    can_see_events = request.user.has_perm('monitor.view_networkevent')
    return {
        'finding': finding,
        'can_see_events': can_see_events,
        'events': finding.events.order_by('timestamp')[:EVENTS_SHOWN_ON_DETAIL] if can_see_events else [],
        'events_truncated': finding.event_count > EVENTS_SHOWN_ON_DETAIL,
        'events_shown': EVENTS_SHOWN_ON_DETAIL,
        'history': finding.status_history.select_related('changed_by'),
        'status_form': status_form or FindingStatusForm(finding=finding),
        'verdict_form': verdict_form or FindingVerdictForm(
            initial={'verdict': Finding.Verdict.SUSPECTED if finding.is_confirmed else Finding.Verdict.CONFIRMED}),
    }


@require_perm('monitor.view_finding')
def finding_detail(request, pk):
    finding = get_object_or_404(Finding.objects.select_related('upload'), pk=pk)
    return render(request, 'monitor/finding_detail.html', _detail_context(request, finding))


@require_POST
@require_perm('monitor.change_finding')
def finding_update_status(request, pk):
    with transaction.atomic():
        finding = get_object_or_404(Finding.objects.select_for_update(), pk=pk)
        form = FindingStatusForm(request.POST, finding=finding)
        if form.is_valid():
            finding.set_status(form.cleaned_data['status'], user=request.user, note=form.cleaned_data['note'])
            messages.success(request, f'Status changed to {finding.get_status_display()}.')
            return redirect('monitor:finding_detail', pk=pk)
    return render(request, 'monitor/finding_detail.html', _detail_context(request, finding, status_form=form),
                  status=400)


@require_POST
@require_perm('monitor.confirm_attack')
def finding_update_verdict(request, pk):
    with transaction.atomic():
        finding = get_object_or_404(Finding.objects.select_for_update(), pk=pk)
        form = FindingVerdictForm(request.POST)
        if form.is_valid():
            try:
                change = finding.set_verdict(form.cleaned_data['verdict'], user=request.user,
                                             note=form.cleaned_data['note'])
            except ValueError as exc:
                form.add_error('verdict', str(exc))
            else:
                if change is None:
                    form.add_error('verdict', 'The finding already has this verdict.')
                else:
                    messages.success(request, f'Verdict changed to {finding.get_verdict_display()}.')
                    return redirect('monitor:finding_detail', pk=pk)
    return render(request, 'monitor/finding_detail.html', _detail_context(request, finding, verdict_form=form),
                  status=400)


# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------

@require_perm('monitor.view_logupload')
def logs(request):
    uploads = (LogUpload.objects.select_related('uploaded_by')
               .annotate(finding_count=Count('findings')).order_by('-uploaded_at'))
    return render(request, 'monitor/logs.html', {'page': Paginator(uploads, 20).get_page(request.GET.get('page'))})


@require_perm('monitor.add_logupload')
def upload_logs(request):
    if request.method == 'POST':
        form = LogUploadForm(request.POST, request.FILES)
        if getattr(request, 'upload_too_large', False):
            form.is_valid()  # populate cleaned_data/errors for the other fields
            form.errors.pop('file', None)
            form.add_error('file', f'File is too large. Maximum size is {settings.MAX_LOG_UPLOAD_SIZE:,} bytes.')
        elif form.is_valid():
            try:
                upload = import_log_csv(form.cleaned_data['file'], user=request.user)
            except LogImportError as exc:
                form.add_error('file', str(exc))
            else:
                n = upload.findings.count()
                summary = (f'Imported {upload.imported_rows} of {upload.total_rows} rows from '
                           f'"{upload.original_filename}"; {n} new finding{"s" if n != 1 else ""}.')
                if upload.status == LogUpload.Status.FAILED:
                    messages.error(request, f'No valid rows in "{upload.original_filename}". See the row errors below.')
                elif upload.rejected_rows:
                    messages.warning(request, f'{summary} {upload.rejected_rows} row(s) were rejected.')
                else:
                    messages.success(request, summary)
                return redirect('monitor:logs')
        status = 400
    else:
        form, status = LogUploadForm(), 200
    return render(request, 'monitor/upload.html', {
        'form': form, 'max_mb': settings.MAX_LOG_UPLOAD_SIZE / (1024 * 1024),
    }, status=status)


# ---------------------------------------------------------------------------
# Later phases
# ---------------------------------------------------------------------------

def ip_reputation(request):
    return render(request, 'monitor/placeholder.html', {
        'title': 'IP Reputation',
        'description': 'Check IP addresses against AbuseIPDB and cache reputation results.',
        'phase': 'Phase 3',
    })


def reports(request):
    return render(request, 'monitor/placeholder.html', {
        'title': 'Reports',
        'description': 'Generate security findings reports for review and handoff.',
        'phase': 'Phase 5',
    })
