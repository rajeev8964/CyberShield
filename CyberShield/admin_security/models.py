from django.conf import settings
from django.db import models


class AdminAccountProfile(models.Model):
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="admin_account_profile",
    )
    role = models.CharField(max_length=100)

    def __str__(self):
        return f"{self.user} · {self.role}"


class AdminLoginThrottle(models.Model):
    key = models.CharField(max_length=64, primary_key=True)
    failures = models.PositiveSmallIntegerField(default=0)
    window_started_at = models.DateTimeField()
    locked_until = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "Admin login throttle"
        verbose_name_plural = "Admin login throttles"
