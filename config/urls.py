"""Root URL configuration for the Network Security Monitor."""

from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path

from monitor.forms import PendingAwareAuthenticationForm
from monitor.views import register, register_done

urlpatterns = [
    path('admin/', admin.site.urls),
    # Login, logout and account requests are exposed; password reset by email is not enabled.
    path('accounts/login/', auth_views.LoginView.as_view(
        redirect_authenticated_user=True, authentication_form=PendingAwareAuthenticationForm), name='login'),
    # Self-service account requests; accounts stay inactive until an administrator approves them.
    path('accounts/register/', register, name='register'),
    path('accounts/register/done/', register_done, name='register_done'),
    path('accounts/logout/', auth_views.LogoutView.as_view(), name='logout'),  # POST only
    path('', include('monitor.urls')),
]
