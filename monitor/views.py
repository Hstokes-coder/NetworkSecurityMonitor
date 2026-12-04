"""Views for the Network Security Monitor.

Authentication: every view requires login (LoginRequiredMiddleware).
Authorization: each view also checks a model permission; see monitor/roles.py.
"""

from datetime import date

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_not_required, permission_required
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, OuterRef, Q, Subquery
from django.http import HttpResponse
from django.utils.text import slugify
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.http import urlencode
from django.views.decorators.http import require_POST

from . import abuseipdb
from .forms import (AccountDecisionForm, AccountRequestForm, FindingStatusForm, FindingVerdictForm, IPLookupForm,
                    LogUploadForm)
from .markdown_render import render_markdown
from .models import Finding, IPReputation, LogUpload, NetworkEvent, SecurityReport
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
    qs = Finding.objects.annotate(source_score=Subquery(
        IPReputation.objects.filter(ip_address=OuterRef('source_ip')).values('abuse_confidence_score')[:1]))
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
        'reputations': _reputation_panels(request, finding),
        'status_form': status_form or FindingStatusForm(finding=finding),
        'verdict_form': verdict_form or FindingVerdictForm(
            initial={'verdict': Finding.Verdict.SUSPECTED if finding.is_confirmed else Finding.Verdict.CONFIRMED}),
    }


def _reputation_panels(request, finding):
    """Cached AbuseIPDB data for the finding's source and destination IPs."""
    if not request.user.has_perm('monitor.view_ipreputation'):
        return []
    ips = [(label, ip) for label, ip in (('Source', finding.source_ip), ('Destination', finding.destination_ip)) if ip]
    cached = {str(r.ip_address): r for r in IPReputation.objects.filter(ip_address__in=[ip for _, ip in ips])}
    return [{'label': label, 'ip': ip, 'checkable': abuseipdb.is_checkable(ip), 'reputation': cached.get(ip)}
            for label, ip in ips]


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

@require_perm('monitor.view_ipreputation')
def ip_reputation(request):
    """Show a cached result for ?ip=, the lookup form, and all cached lookups."""
    selected = None
    ip_param = request.GET.get('ip', '').strip()
    if ip_param:
        try:
            ip = abuseipdb.normalize_ip(ip_param)
        except abuseipdb.InvalidIP as exc:
            messages.error(request, str(exc))
        else:
            selected = {
                'ip': ip,
                'checkable': abuseipdb.is_checkable(ip),
                'reputation': IPReputation.objects.filter(ip_address=ip).first(),
                'finding_count': (Finding.objects.filter(Q(source_ip=ip) | Q(destination_ip=ip)).count()
                                  if request.user.has_perm('monitor.view_finding') else None),
            }
    q = request.GET.get('q', '').strip()[:45]
    cached = IPReputation.objects.select_related('checked_by')
    if q:
        cached = cached.filter(Q(ip_address__startswith=q) | Q(isp__icontains=q) | Q(country_code__iexact=q))
    query = request.GET.copy()
    query.pop('page', None)
    return render(request, 'monitor/ip_reputation.html', {
        'form': IPLookupForm(initial={'ip': selected['ip'] if selected else ''}),
        'selected': selected,
        'page': Paginator(cached, 20).get_page(request.GET.get('page')),
        'querystring': query.urlencode(), 'q': q,
        'api_configured': bool(settings.ABUSEIPDB_API_KEY),
        'paused_until': abuseipdb.paused_until(),
        'cache_hours': settings.ABUSEIPDB_CACHE_HOURS,
    })


def _return_finding_url(request):
    """Server-built URL of the finding page to return to, or None.

    The client sends only an optional finding ID; the redirect target is always
    built with reverse(), never taken from the request, so no user-supplied URL
    can be redirected to (CodeQL py/url-redirection).
    """
    raw = request.POST.get('return_finding', '')
    if not (raw.isascii() and raw.isdigit()):
        return None
    pk = int(raw)
    if pk < 1 or not Finding.objects.filter(pk=pk).exists():
        return None
    return reverse('monitor:finding_detail', args=[pk])


@require_POST
@require_perm('monitor.check_ipreputation')
def ip_lookup(request):
    """Run a (quota-consuming) AbuseIPDB lookup, then redirect back."""
    form = IPLookupForm(request.POST)
    return_url = _return_finding_url(request)

    if not form.is_valid():
        messages.error(request, ' '.join(form.errors.get('ip', ['Enter a valid IP address.'])))
        return redirect(return_url or reverse('monitor:ip_reputation'))

    ip = form.cleaned_data['ip']  # normalized by ipaddress; only ever placed in the query string
    destination = return_url or f"{reverse('monitor:ip_reputation')}?{urlencode({'ip': ip})}"
    try:
        result = abuseipdb.check_ip(ip, user=request.user, force_refresh=form.cleaned_data['refresh'])
    except abuseipdb.NonPublicIP as exc:
        messages.info(request, str(exc))
    except abuseipdb.RateLimited as exc:
        messages.warning(request, str(exc))
    except abuseipdb.AbuseIPDBError as exc:
        messages.error(request, str(exc))
    else:
        rep = result.reputation
        summary = f'{ip}: {rep.abuse_confidence_score}% abuse confidence ({rep.level.label}), {rep.total_reports} reports.'
        if result.stale:
            messages.warning(request, f'{summary} {result.warning}')
        elif result.from_cache:
            messages.info(request, f'{summary} Cached result from {rep.checked_at:%Y-%m-%d %H:%M} UTC; '
                                   f'tick "Ignore cached result" to refresh.')
        else:
            messages.success(request, f'Checked {summary}')
    return redirect(destination)


@require_perm('monitor.view_securityreport')
def reports(request):
    q = request.GET.get('q', '').strip()[:100]
    qs = SecurityReport.objects.select_related('created_by').annotate(finding_count=Count('findings'))
    if q:
        qs = qs.filter(Q(title__icontains=q) | Q(scope__icontains=q))
    query = request.GET.copy()
    query.pop('page', None)
    return render(request, 'monitor/reports.html', {
        'page': Paginator(qs.order_by('-created_at'), 20).get_page(request.GET.get('page')),
        'q': q, 'querystring': query.urlencode(),
    })


@require_perm('monitor.view_securityreport')
def report_detail(request, pk):
    report = get_object_or_404(SecurityReport.objects.select_related('created_by'), pk=pk)
    return render(request, 'monitor/report_detail.html', {
        'report': report,
        'body': render_markdown(report.markdown),
        'findings': report.findings.all() if request.user.has_perm('monitor.view_finding') else None,
    })


@require_perm('monitor.view_securityreport')
def report_download(request, pk):
    report = get_object_or_404(SecurityReport, pk=pk)
    filename = f'{slugify(report.title)[:80] or "security-report"}-{report.created_at:%Y%m%d}.md'
    response = HttpResponse(report.markdown, content_type='text/markdown; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="{filename}"'
    response['X-Content-Type-Options'] = 'nosniff'
    return response


# ---------------------------------------------------------------------------
# Account requests (self-service registration + administrator approval)
# ---------------------------------------------------------------------------

def _registration_limited(request, ip):
    """Count this attempt; True if the IP exceeded the hourly attempt limit."""
    from .ratelimit import hit
    return hit(f'register:attempts:{ip}', settings.REGISTRATION_MAX_ATTEMPTS_PER_HOUR, 3600)


@login_not_required
def register(request):
    from .accounts import create_request
    from .client_ip import get_client_ip
    from .models import AccountRequest
    from .ratelimit import count, hit

    if request.user.is_authenticated:
        return redirect('monitor:dashboard')
    ip = get_client_ip(request) or 'unknown'
    if request.method == 'POST':
        if _registration_limited(request, ip):
            return render(request, 'registration/register_limited.html', status=429)
        form = AccountRequestForm(request.POST)
        if form.is_bot():
            return redirect('register_done')  # silently discard; reveal nothing to the bot
        if form.is_valid():
            accounts_key = f'register:accounts:{ip}'
            if count(accounts_key) >= settings.REGISTRATION_MAX_ACCOUNTS_PER_DAY:
                return render(request, 'registration/register_limited.html', status=429)
            pending = AccountRequest.objects.filter(status=AccountRequest.Status.PENDING).count()
            if pending >= settings.REGISTRATION_MAX_PENDING:
                form.add_error(None, 'New account requests are temporarily closed. Please try again later '
                                     'or contact an administrator.')
            else:
                d = form.cleaned_data
                create_request(username=d['username'], email=d['email'], password=d['password1'],
                               first_name=d['first_name'], last_name=d['last_name'], reason=d['reason'],
                               ip=None if ip == 'unknown' else ip)
                hit(accounts_key, settings.REGISTRATION_MAX_ACCOUNTS_PER_DAY, 86400)
                return redirect('register_done')
        status = 400
    else:
        form, status = AccountRequestForm(), 200
    return render(request, 'registration/register.html', {'form': form}, status=status)


@login_not_required
def register_done(request):
    return render(request, 'registration/register_done.html')


@require_perm('monitor.approve_accountrequest')
def account_requests(request):
    from .models import AccountRequest
    status = request.GET.get('status', 'pending')
    if status not in {'pending', 'approved', 'rejected', 'all'}:
        status = 'pending'
    qs = AccountRequest.objects.select_related('user', 'reviewed_by')
    if status != 'all':
        qs = qs.filter(status=status)
    order = 'requested_at' if status == 'pending' else '-requested_at'  # oldest pending first
    query = request.GET.copy()
    query.pop('page', None)
    return render(request, 'monitor/account_requests.html', {
        'page': Paginator(qs.order_by(order), 25).get_page(request.GET.get('page')),
        'status': status, 'querystring': query.urlencode(),
        'counts': dict(AccountRequest.objects.values_list('status').annotate(n=Count('id'))),
        'decision_form': AccountDecisionForm(),
    })


@require_POST
@require_perm('monitor.approve_accountrequest')
def account_request_decide(request, pk):
    from .accounts import AccountRequestError, approve, reject
    form = AccountDecisionForm(request.POST)
    if not form.is_valid():
        errors = '; '.join(e for errs in form.errors.values() for e in errs)
        messages.error(request, f'Request not updated: {errors}')
        return redirect('monitor:account_requests')
    d = form.cleaned_data
    try:
        if d['decision'] == 'approve':
            req = approve(pk, reviewer=request.user, role=d['role'], note=d['note'])
            messages.success(request, f'Approved "{req.user.get_username()}" as {req.assigned_role}.')
        else:
            req = reject(pk, reviewer=request.user, note=d['note'])
            messages.success(request, f'Rejected the request from "{req.user.get_username()}".')
    except AccountRequestError as exc:
        messages.error(request, str(exc))
    return redirect('monitor:account_requests')
