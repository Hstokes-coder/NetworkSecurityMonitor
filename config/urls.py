"""Root URL configuration for the Network Security Monitor."""

from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path

urlpatterns = [
    path('admin/', admin.site.urls),
    # Only login and logout are exposed; password reset by email is not enabled.
    path('accounts/login/', auth_views.LoginView.as_view(redirect_authenticated_user=True), name='login'),
    path('accounts/logout/', auth_views.LogoutView.as_view(), name='logout'),  # POST only
    path('', include('monitor.urls')),
]
