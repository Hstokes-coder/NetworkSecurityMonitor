from django.urls import path

from . import views

app_name = 'monitor'

urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('logs/', views.logs, name='logs'),
    path('findings/', views.findings, name='findings'),
    path('findings/<int:pk>/', views.finding_detail, name='finding_detail'),
    path('ip-reputation/', views.ip_reputation, name='ip_reputation'),
    path('reports/', views.reports, name='reports'),
]
