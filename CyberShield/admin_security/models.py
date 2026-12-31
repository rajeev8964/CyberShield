from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models


class AdminRecoveryEmail(models.Model):
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="admin_recovery_email",
    )
    email = models.EmailField()
    verified_at = models.DateTimeField(null=True, blank=True)

    def is_verified_for(self, user):
        return bool(
            self.verified_at
            and self.email
            and user.email
            and self.email.casefold() == user.email.casefold()
        )


class AdminLoginThrottle(models.Model):
    key = models.CharField(max_length=64, primary_key=True)
    failures = models.PositiveSmallIntegerField(default=0)
    window_started_at = models.DateTimeField()
    locked_until = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "Admin login throttle"
        verbose_name_plural = "Admin login throttles"


class SecurityPolicy(models.Model):
    password_min_length = models.PositiveSmallIntegerField(
        default=12,
        validators=[MinValueValidator(12), MaxValueValidator(128)],
    )
    max_failed_login_attempts = models.PositiveSmallIntegerField(
        default=5,
        validators=[MinValueValidator(3), MaxValueValidator(10)],
    )
    login_lockout_minutes = models.PositiveSmallIntegerField(
        default=15,
        validators=[MinValueValidator(5), MaxValueValidator(120)],
    )
    session_timeout_minutes = models.PositiveSmallIntegerField(
        default=30,
        validators=[MinValueValidator(5), MaxValueValidator(240)],
    )
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
    )

    class Meta:
        verbose_name = "Security policy"
        verbose_name_plural = "Security policy"

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    @classmethod
    def current(cls):
        policy, _ = cls.objects.get_or_create(pk=1)
        return policy
