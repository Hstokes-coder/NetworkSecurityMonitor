"""Data models for the Network Security Monitor.

LogUpload          one uploaded CSV file (the raw file is not retained)
NetworkEvent       one parsed row from a log upload
Finding            a security finding produced by a detection rule or an analyst
FindingStatusChange  audit trail of every finding status transition
"""

from datetime import timedelta

from django.conf import settings
from django.db import models, transaction
from django.utils import timezone


class LogUpload(models.Model):
    class Status(models.TextChoices):
        PENDING = 'pending', 'Pending'
        PROCESSED = 'processed', 'Processed'
        PARTIAL = 'partial', 'Processed with errors'
        FAILED = 'failed', 'Failed'

    MAX_STORED_ERRORS = 50

    original_filename = models.CharField(max_length=255)
    sha256 = models.CharField(max_length=64, unique=True, help_text='Fingerprint used to reject duplicate imports.')
    size_bytes = models.PositiveIntegerField()
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                    on_delete=models.SET_NULL, related_name='log_uploads')
    uploaded_at = models.DateTimeField(auto_now_add=True)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.PENDING)
    total_rows = models.PositiveIntegerField(default=0)
    imported_rows = models.PositiveIntegerField(default=0)
    rejected_rows = models.PositiveIntegerField(default=0)
    errors = models.JSONField(default=list, blank=True,
                              help_text=f'First {MAX_STORED_ERRORS} row-level validation errors.')

    class Meta:
        ordering = ['-uploaded_at']

    def __str__(self):
        return f'{self.original_filename} ({self.get_status_display()})'


class NetworkEvent(models.Model):
    class Protocol(models.TextChoices):
        TCP = 'TCP'
        UDP = 'UDP'
        ICMP = 'ICMP'
        OTHER = 'OTHER', 'Other'

    class Action(models.TextChoices):
        ALLOW = 'ALLOW', 'Allow'
        DENY = 'DENY', 'Deny'
        DROP = 'DROP', 'Drop'

    upload = models.ForeignKey(LogUpload, on_delete=models.CASCADE, related_name='events')
    timestamp = models.DateTimeField()
    src_ip = models.GenericIPAddressField()
    src_port = models.PositiveIntegerField(null=True, blank=True)
    dst_ip = models.GenericIPAddressField()
    dst_port = models.PositiveIntegerField(null=True, blank=True)
    protocol = models.CharField(max_length=5, choices=Protocol.choices)
    action = models.CharField(max_length=5, choices=Action.choices)
    bytes_sent = models.PositiveBigIntegerField(default=0)

    class Meta:
        ordering = ['timestamp']
        indexes = [
            models.Index(fields=['src_ip', 'timestamp']),
            models.Index(fields=['dst_port']),
            models.Index(fields=['action']),
        ]
        constraints = [
            models.CheckConstraint(condition=models.Q(src_port__lte=65535), name='event_src_port_range'),
            models.CheckConstraint(condition=models.Q(dst_port__lte=65535), name='event_dst_port_range'),
        ]

    def __str__(self):
        return f'{self.timestamp:%Y-%m-%d %H:%M:%S} {self.src_ip} → {self.dst_ip}:{self.dst_port} {self.action}'


class Finding(models.Model):
    class Risk(models.IntegerChoices):
        # Integer values make "order by severity" a simple sort.
        LOW = 1, 'Low'
        MEDIUM = 2, 'Medium'
        HIGH = 3, 'High'
        CRITICAL = 4, 'Critical'

    class Status(models.TextChoices):
        OPEN = 'open', 'Open'
        INVESTIGATING = 'investigating', 'Investigating'
        RESOLVED = 'resolved', 'Resolved'
        FALSE_POSITIVE = 'false_positive', 'False Positive'

    class Rule(models.TextChoices):
        PORT_SCAN = 'port_scan', 'Port Scan'
        REPEATED_DENIED = 'repeated_denied', 'Repeated Denied Connections'
        SENSITIVE_PORT = 'sensitive_port', 'Sensitive Port Access'
        LARGE_TRANSFER = 'large_transfer', 'Large Data Transfer'
        MANUAL = 'manual', 'Manual'

    class Verdict(models.TextChoices):
        # Automated detections are never "confirmed": a person (or an audited
        # agent action) must confirm that the activity was a real attack.
        SUSPECTED = 'suspected', 'Suspicious activity'
        CONFIRMED = 'confirmed', 'Confirmed attack'

    CLOSED_STATUSES = {Status.RESOLVED, Status.FALSE_POSITIVE}

    title = models.CharField(max_length=200)
    description = models.TextField()
    rule = models.CharField(max_length=20, choices=Rule.choices, default=Rule.MANUAL)
    risk_level = models.PositiveSmallIntegerField(choices=Risk.choices, default=Risk.MEDIUM)
    status = models.CharField(max_length=15, choices=Status.choices, default=Status.OPEN)
    verdict = models.CharField(max_length=10, choices=Verdict.choices, default=Verdict.SUSPECTED)
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    destination_ip = models.GenericIPAddressField(null=True, blank=True)
    upload = models.ForeignKey(LogUpload, null=True, blank=True, on_delete=models.CASCADE, related_name='findings')
    events = models.ManyToManyField(NetworkEvent, blank=True, related_name='findings')
    event_count = models.PositiveIntegerField(default=0)
    first_seen = models.DateTimeField(null=True, blank=True)
    last_seen = models.DateTimeField(null=True, blank=True)
    analyst_notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    resolved_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-risk_level', '-created_at']
        indexes = [models.Index(fields=['status', 'risk_level'])]
        permissions = [('confirm_attack', 'Can confirm a finding as an attack')]
        constraints = [
            # A detection rule fires at most once per source IP per upload.
            models.UniqueConstraint(fields=['rule', 'source_ip', 'upload'], name='unique_finding_per_rule_source_upload',
                                    condition=~models.Q(rule='manual')),
        ]

    def __str__(self):
        return f'[{self.get_risk_level_display()}] {self.title}'

    @property
    def is_open(self):
        return self.status not in self.CLOSED_STATUSES

    @property
    def is_confirmed(self):
        return self.verdict == self.Verdict.CONFIRMED

    def set_status(self, new_status, user=None, note='', actor=''):
        """Change status and record the transition in the audit trail.

        `actor` identifies non-user callers (e.g. 'mcp-agent') for the audit log.
        Marking a finding a false positive also withdraws any "confirmed" verdict.
        Returns the FindingStatusChange, or None if the status was unchanged.
        """
        new_status = self.Status(new_status)  # raises ValueError for invalid values
        if new_status == self.status:
            return None
        new_verdict = self.Verdict.SUSPECTED if new_status == self.Status.FALSE_POSITIVE else self.verdict
        return self._record_change(new_status, new_verdict, user, actor, note)

    def set_verdict(self, new_verdict, user=None, note='', actor=''):
        """Confirm (or withdraw confirmation of) an attack, recorded in the audit trail."""
        new_verdict = self.Verdict(new_verdict)
        if new_verdict == self.verdict:
            return None
        if new_verdict == self.Verdict.CONFIRMED and self.status == self.Status.FALSE_POSITIVE:
            raise ValueError('A false-positive finding cannot be confirmed; reopen it first.')
        return self._record_change(self.status, new_verdict, user, actor, note)

    def _record_change(self, new_status, new_verdict, user, actor, note):
        with transaction.atomic():
            change = FindingStatusChange.objects.create(
                finding=self, old_status=self.status, new_status=new_status,
                old_verdict=self.verdict, new_verdict=new_verdict,
                changed_by=user, actor=actor, note=note,
            )
            if new_status != self.status:
                self.resolved_at = timezone.now() if new_status in self.CLOSED_STATUSES else None
            self.status = new_status
            self.verdict = new_verdict
            self.save(update_fields=['status', 'verdict', 'resolved_at', 'updated_at'])
        return change


class FindingStatusChange(models.Model):
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name='status_history')
    old_status = models.CharField(max_length=15, choices=Finding.Status.choices)
    new_status = models.CharField(max_length=15, choices=Finding.Status.choices)
    old_verdict = models.CharField(max_length=10, choices=Finding.Verdict.choices, blank=True)
    new_verdict = models.CharField(max_length=10, choices=Finding.Verdict.choices, blank=True)
    changed_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    actor = models.CharField(max_length=50, blank=True, help_text='Non-user actor, e.g. "mcp-agent".')
    note = models.TextField(blank=True)
    changed_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-changed_at']

    def __str__(self):
        return f'{self.finding_id}: {self.old_status} → {self.new_status}'


class IPReputation(models.Model):
    """Cached AbuseIPDB result for one public IP address.

    An abuse confidence score reflects community reports; it is evidence for an
    analyst to weigh, not proof that the address is malicious.
    """

    class Level(models.TextChoices):
        # Score 0 does not mean "no reports": allowlisted addresses score 0 regardless.
        NONE = 'none', 'None'
        LOW = 'low', 'Low'
        MEDIUM = 'medium', 'Medium'
        HIGH = 'high', 'High'

    ip_address = models.GenericIPAddressField(unique=True)
    abuse_confidence_score = models.PositiveSmallIntegerField()
    total_reports = models.PositiveIntegerField(default=0)
    num_distinct_users = models.PositiveIntegerField(default=0)
    last_reported_at = models.DateTimeField(null=True, blank=True)
    country_code = models.CharField(max_length=2, blank=True)
    usage_type = models.CharField(max_length=100, blank=True)
    isp = models.CharField(max_length=255, blank=True)
    domain = models.CharField(max_length=255, blank=True)
    is_tor = models.BooleanField(default=False)
    is_whitelisted = models.BooleanField(null=True)
    checked_at = models.DateTimeField()
    checked_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name='+')

    class Meta:
        ordering = ['-checked_at']
        constraints = [
            models.CheckConstraint(condition=models.Q(abuse_confidence_score__lte=100), name='abuse_score_0_100'),
        ]
        # Lookups spend the daily API quota, so running one is a separate permission.
        permissions = [('check_ipreputation', 'Can run AbuseIPDB lookups')]

    def __str__(self):
        return f'{self.ip_address}: {self.abuse_confidence_score}%'

    @property
    def level(self):
        score = self.abuse_confidence_score
        if score == 0:
            return self.Level.NONE
        if score < 25:
            return self.Level.LOW
        if score < 75:
            return self.Level.MEDIUM
        return self.Level.HIGH

    def is_fresh(self, max_age_hours=None):
        hours = settings.ABUSEIPDB_CACHE_HOURS if max_age_hours is None else max_age_hours
        return timezone.now() - self.checked_at < timedelta(hours=hours)


class SecurityReport(models.Model):
    """A security findings report (Markdown), typically written by the report Agent Skill via MCP."""

    MAX_MARKDOWN_CHARS = 200_000

    title = models.CharField(max_length=200)
    markdown = models.TextField(help_text='Report body in Markdown. Rendered with HTML escaped.')
    scope = models.CharField(max_length=500, blank=True, help_text='Filters/time range the report covers.')
    findings = models.ManyToManyField(Finding, blank=True, related_name='reports')
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name='+')
    actor = models.CharField(max_length=50, blank=True, help_text='Non-user author, e.g. "mcp-agent".')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return self.title


class AccountRequest(models.Model):
    """A self-service request for a user account, pending administrator approval.

    The requested user is created inactive with no roles; only an administrator
    (permission monitor.approve_accountrequest, held by no role group) can
    activate it and assign the Viewer or Analyst role.
    """

    class Status(models.TextChoices):
        PENDING = 'pending', 'Pending'
        APPROVED = 'approved', 'Approved'
        REJECTED = 'rejected', 'Rejected'

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='account_request')
    reason = models.TextField(max_length=500, blank=True, help_text='Why the applicant needs access.')
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)
    requested_at = models.DateTimeField(auto_now_add=True)
    requester_ip = models.GenericIPAddressField(null=True, blank=True, help_text='For abuse review.')
    reviewed_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                    on_delete=models.SET_NULL, related_name='+')
    reviewed_at = models.DateTimeField(null=True, blank=True)
    assigned_role = models.CharField(max_length=50, blank=True)
    review_note = models.TextField(max_length=1000, blank=True)

    class Meta:
        ordering = ['-requested_at']
        indexes = [models.Index(fields=['status', 'requested_at'])]
        permissions = [('approve_accountrequest', 'Can approve or reject account requests')]

    def __str__(self):
        return f'{self.user.get_username()} ({self.get_status_display()})'
