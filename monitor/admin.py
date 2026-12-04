from django.contrib import admin

from .models import AccountRequest, Finding, FindingStatusChange, IPReputation, LogUpload, NetworkEvent, SecurityReport


@admin.register(LogUpload)
class LogUploadAdmin(admin.ModelAdmin):
    list_display = ('original_filename', 'status', 'imported_rows', 'rejected_rows', 'uploaded_by', 'uploaded_at')
    list_filter = ('status',)
    readonly_fields = ('sha256', 'size_bytes', 'uploaded_at', 'errors')


@admin.register(NetworkEvent)
class NetworkEventAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'protocol', 'action', 'bytes_sent')
    list_filter = ('protocol', 'action')
    search_fields = ('src_ip', 'dst_ip')
    raw_id_fields = ('upload',)


class StatusChangeInline(admin.TabularInline):
    model = FindingStatusChange
    extra = 0
    can_delete = False
    readonly_fields = ('old_status', 'new_status', 'changed_by', 'actor', 'note', 'changed_at')


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ('title', 'risk_level', 'status', 'rule', 'source_ip', 'event_count', 'created_at')
    list_filter = ('risk_level', 'status', 'rule')
    search_fields = ('title', 'source_ip', 'destination_ip')
    raw_id_fields = ('upload',)
    exclude = ('events',)
    inlines = [StatusChangeInline]
    # Status is changed via set_status() so the audit trail stays complete.
    readonly_fields = ('status', 'resolved_at', 'created_at', 'updated_at')


@admin.register(IPReputation)
class IPReputationAdmin(admin.ModelAdmin):
    list_display = ('ip_address', 'abuse_confidence_score', 'total_reports', 'country_code', 'isp', 'checked_at')
    search_fields = ('ip_address', 'isp', 'domain')
    readonly_fields = [f.name for f in IPReputation._meta.fields]  # cache rows come only from the API


@admin.register(SecurityReport)
class SecurityReportAdmin(admin.ModelAdmin):
    list_display = ('title', 'created_by', 'actor', 'created_at')
    search_fields = ('title', 'scope')
    readonly_fields = ('created_by', 'actor', 'created_at')
    filter_horizontal = ('findings',)


@admin.register(AccountRequest)
class AccountRequestAdmin(admin.ModelAdmin):
    """Read-only in Django admin: decisions go through the Account Requests page,
    which enforces the Viewer/Analyst-only role rule and records the reviewer."""
    list_display = ('user', 'status', 'assigned_role', 'requested_at', 'reviewed_by', 'reviewed_at')
    list_filter = ('status', 'assigned_role')
    search_fields = ('user__username', 'user__email')

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
