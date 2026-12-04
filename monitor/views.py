"""Views for the Network Security Monitor."""

from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, render

from .models import Finding, LogUpload, NetworkEvent

OPEN_Q = ~Q(status__in=Finding.CLOSED_STATUSES)
EVENTS_SHOWN_ON_DETAIL = 200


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
        'recent_uploads': LogUpload.objects.all()[:5],
    }
    return render(request, 'monitor/dashboard.html', context)


def _valid(value, choices):
    return value if value in {str(v) for v, _ in choices} else ''


def findings(request):
    filters = {
        'risk': _valid(request.GET.get('risk', ''), Finding.Risk.choices),
        'status': _valid(request.GET.get('status', ''), Finding.Status.choices + [('active', '')]),
        'verdict': _valid(request.GET.get('verdict', ''), Finding.Verdict.choices),
        'rule': _valid(request.GET.get('rule', ''), Finding.Rule.choices),
        'q': request.GET.get('q', '').strip()[:45],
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

    page = Paginator(qs, 25).get_page(request.GET.get('page'))
    query = request.GET.copy()
    query.pop('page', None)
    return render(request, 'monitor/findings.html', {
        'page': page, 'filters': filters, 'querystring': query.urlencode(),
        'risk_choices': sorted(Finding.Risk.choices, reverse=True),
        'status_choices': Finding.Status.choices, 'verdict_choices': Finding.Verdict.choices,
        'rule_choices': [c for c in Finding.Rule.choices if c[0] != Finding.Rule.MANUAL],
    })


def finding_detail(request, pk):
    finding = get_object_or_404(Finding.objects.select_related('upload'), pk=pk)
    return render(request, 'monitor/finding_detail.html', {
        'finding': finding,
        'events': finding.events.order_by('timestamp')[:EVENTS_SHOWN_ON_DETAIL],
        'events_truncated': finding.event_count > EVENTS_SHOWN_ON_DETAIL,
        'events_shown': EVENTS_SHOWN_ON_DETAIL,
        'history': finding.status_history.select_related('changed_by'),
    })


def logs(request):
    uploads = LogUpload.objects.annotate(finding_count=Count('findings')).order_by('-uploaded_at')
    return render(request, 'monitor/logs.html', {'page': Paginator(uploads, 20).get_page(request.GET.get('page'))})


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
