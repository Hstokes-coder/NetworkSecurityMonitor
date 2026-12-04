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
