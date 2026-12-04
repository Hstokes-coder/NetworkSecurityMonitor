from django.urls import path

from . import views

app_name = 'monitor'

urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('logs/', views.logs, name='logs'),
    path('logs/upload/', views.upload_logs, name='upload_logs'),
    path('findings/', views.findings, name='findings'),
    path('findings/<int:pk>/', views.finding_detail, name='finding_detail'),
    path('findings/<int:pk>/status/', views.finding_update_status, name='finding_update_status'),
    path('findings/<int:pk>/verdict/', views.finding_update_verdict, name='finding_update_verdict'),
    path('ip-reputation/', views.ip_reputation, name='ip_reputation'),
    path('ip-reputation/lookup/', views.ip_lookup, name='ip_lookup'),
    path('reports/', views.reports, name='reports'),
    path('account-requests/', views.account_requests, name='account_requests'),
    path('account-requests/<int:pk>/decide/', views.account_request_decide, name='account_request_decide'),
    path('reports/<int:pk>/', views.report_detail, name='report_detail'),
    path('reports/<int:pk>/download/', views.report_download, name='report_download'),
]
