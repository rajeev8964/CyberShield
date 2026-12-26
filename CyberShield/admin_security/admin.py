from django.contrib import admin

from .models import AdminAccountProfile


@admin.register(AdminAccountProfile)
class AdminAccountProfileAdmin(admin.ModelAdmin):
    list_display = ("user", "role")
    search_fields = ("user__username", "user__email", "role")