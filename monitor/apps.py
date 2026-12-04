from django.apps import AppConfig
from django.db.models.signals import post_migrate


class MonitorConfig(AppConfig):
    name = 'monitor'
    verbose_name = 'Network Security Monitor'

    def ready(self):
        from .roles import sync_roles

        # Runs after django.contrib.auth has created this app's permissions.
        post_migrate.connect(sync_roles, sender=self, dispatch_uid='monitor.sync_roles')
