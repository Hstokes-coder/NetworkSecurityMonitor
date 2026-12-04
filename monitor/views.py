"""Views for the Network Security Monitor.

Phase 1 provides the page skeleton. Data-backed context (log uploads,
findings, IP reputation) is wired in later phases once models exist.
"""

from django.shortcuts import render

RISK_LEVELS = ['Critical', 'High', 'Medium', 'Low']


def dashboard(request):
    context = {
        'stats': [
            {'label': 'Log Events Ingested', 'value': 0, 'tone': 'info'},
            {'label': 'Open Findings', 'value': 0, 'tone': 'warn'},
            {'label': 'Critical / High', 'value': 0, 'tone': 'danger'},
            {'label': 'IPs Checked', 'value': 0, 'tone': 'ok'},
        ],
        'risk_breakdown': [{'level': level, 'count': 0} for level in RISK_LEVELS],
        'recent_findings': [],
    }
    return render(request, 'monitor/dashboard.html', context)


def logs(request):
    return render(request, 'monitor/placeholder.html', {
        'title': 'Network Logs',
        'description': 'Upload CSV network logs from authorized lab environments for parsing and analysis.',
        'phase': 'Phase 2',
    })


def findings(request):
    return render(request, 'monitor/placeholder.html', {
        'title': 'Security Findings',
        'description': 'Review findings by risk level and track their status from Open to Resolved.',
        'phase': 'Phase 2',
    })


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
