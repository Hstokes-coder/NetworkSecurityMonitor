from django import forms
from django.conf import settings
from django.core.validators import FileExtensionValidator

from .models import Finding

NOTE_HELP = 'Required. Explain the reason for this change; it is recorded in the audit trail.'


class LogUploadForm(forms.Form):
    file = forms.FileField(
        label='CSV log file',
        validators=[FileExtensionValidator(['csv'], message='Only .csv files are accepted.')],
        widget=forms.ClearableFileInput(attrs={'accept': '.csv,text/csv'}),
    )
    authorized = forms.BooleanField(
        label='I confirm this log comes from an authorized lab environment or contains synthetic data.',
    )

    def clean_file(self):
        f = self.cleaned_data['file']
        if f.size > settings.MAX_LOG_UPLOAD_SIZE:
            raise forms.ValidationError(f'File is too large. Maximum size is {settings.MAX_LOG_UPLOAD_SIZE:,} bytes.')
        if f.size == 0:
            raise forms.ValidationError('The file is empty.')
        return f


class FindingStatusForm(forms.Form):
    status = forms.ChoiceField(choices=Finding.Status.choices)
    note = forms.CharField(max_length=1000, widget=forms.Textarea(attrs={'rows': 3}), help_text=NOTE_HELP)

    def __init__(self, *args, finding=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.finding = finding

    def clean_status(self):
        status = self.cleaned_data['status']
        if self.finding and status == self.finding.status:
            raise forms.ValidationError('The finding already has this status.')
        return status


class FindingVerdictForm(forms.Form):
    verdict = forms.ChoiceField(choices=Finding.Verdict.choices)
    note = forms.CharField(max_length=1000, widget=forms.Textarea(attrs={'rows': 3}), help_text=NOTE_HELP)


class IPLookupForm(forms.Form):
    ip = forms.CharField(label='IP address', max_length=45,
                         widget=forms.TextInput(attrs={'placeholder': 'Public IPv4 or IPv6 address',
                                                       'autocomplete': 'off', 'spellcheck': 'false'}))
    refresh = forms.BooleanField(required=False, label='Ignore cached result')

    def clean_ip(self):
        from .abuseipdb import InvalidIP, normalize_ip
        try:
            return normalize_ip(self.cleaned_data['ip'])
        except InvalidIP as exc:
            raise forms.ValidationError(str(exc))


# ---------------------------------------------------------------------------
# Account requests
# ---------------------------------------------------------------------------

from django.contrib.auth import get_user_model  # noqa: E402
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm  # noqa: E402

RESERVED_USERNAMES = {
    'admin', 'administrator', 'root', 'superuser', 'system', 'support', 'security', 'staff',
    'analyst', 'viewer', 'lead-analyst', 'mcp', 'mcp-agent', 'agent', 'claude', 'django', 'postgres',
}


class AccountRequestForm(UserCreationForm):
    """Self-service registration. Deliberately has no role, staff or permission fields:
    anything else posted is ignored, and the account starts inactive (see monitor.accounts)."""

    email = forms.EmailField(max_length=254, help_text='Used by administrators to contact you about this request.')
    first_name = forms.CharField(max_length=150, required=False)
    last_name = forms.CharField(max_length=150, required=False)
    reason = forms.CharField(max_length=500, required=False, widget=forms.Textarea(attrs={'rows': 3}),
                             help_text='Optional: why you need access (course, team, or role).')
    authorized = forms.BooleanField(
        label='I will use this system only for authorized lab monitoring and understand that activity is logged.')
    # Honeypot: hidden from people with CSS; bots that fill every field are discarded silently.
    website = forms.CharField(required=False, label='Leave this field empty')

    class Meta(UserCreationForm.Meta):
        model = get_user_model()
        fields = ('username', 'email', 'first_name', 'last_name')

    def clean_username(self):
        username = super().clean_username()
        if username is None:
            # Django already rejected it (a case-insensitive duplicate) and recorded the error.
            return username
        lowered = username.lower()
        if lowered in RESERVED_USERNAMES or lowered == settings.MCP_AGENT_USERNAME.lower():
            raise forms.ValidationError('This username is reserved. Please choose another.')
        if get_user_model().objects.filter(username__iexact=username).exists():
            raise forms.ValidationError('This username is not available.')
        return username

    def clean_email(self):
        email = get_user_model().objects.normalize_email(self.cleaned_data['email']).strip()
        if get_user_model().objects.filter(email__iexact=email).exists():
            raise forms.ValidationError('An account or pending request already uses this email address.')
        return email

    def is_bot(self):
        return bool(self.data.get('website', '').strip())


class AccountDecisionForm(forms.Form):
    """Administrator decision on one request. Role choices are limited server-side."""

    decision = forms.ChoiceField(choices=[('approve', 'Approve'), ('reject', 'Reject')])
    role = forms.ChoiceField(required=False, choices=[])
    note = forms.CharField(max_length=1000, required=False, widget=forms.Textarea(attrs={'rows': 2}))

    def __init__(self, *args, **kwargs):
        from .accounts import APPROVABLE_ROLES
        super().__init__(*args, **kwargs)
        self.fields['role'].choices = [(r, r) for r in APPROVABLE_ROLES]

    def clean(self):
        data = super().clean()
        if data.get('decision') == 'approve' and not data.get('role'):
            self.add_error('role', 'Choose the role to assign: Viewer or Analyst.')
        if data.get('decision') == 'reject' and not (data.get('note') or '').strip():
            self.add_error('note', 'Give a short reason for the rejection (kept in the audit record).')
        return data


class PendingAwareAuthenticationForm(AuthenticationForm):
    """Login form that tells an applicant (who knows the password) that the request is
    still pending or was rejected, instead of a generic 'wrong password' message."""

    def clean(self):
        try:
            return super().clean()
        except forms.ValidationError:
            username, password = self.cleaned_data.get('username'), self.cleaned_data.get('password')
            user = get_user_model().objects.filter(username=username, is_active=False).first() if username else None
            req = getattr(user, 'account_request', None) if user else None
            if req is not None and password and user.check_password(password):
                if req.status == req.Status.PENDING:
                    raise forms.ValidationError(
                        'Your account request is awaiting administrator approval. You can sign in once it is approved.',
                        code='pending')
                if req.status == req.Status.REJECTED:
                    raise forms.ValidationError(
                        'Your account request was not approved. Contact an administrator if you believe this is a mistake.',
                        code='rejected')
            raise
