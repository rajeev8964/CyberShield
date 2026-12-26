from django.contrib import admin
from django.contrib.admin.options import BaseModelAdmin
from django.contrib.admin.options import ModelAdmin
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.contrib.contenttypes.models import ContentType
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from admin_security.models import AdminAccountProfile


OWNER_EMAIL = "rriscrazy@gmail.com"
OWNER_NAME = "Rajeev Rathour"
OWNER_ROLE = "Founder & CEO"
OWNER_GROUP = "Cyber Shield Founder & CEO"


class Command(BaseCommand):
    help = "Grant the verified founder least-privilege business management access."

    def add_arguments(self, parser):
        parser.add_argument(
            "--apply",
            action="store_true",
            help="Apply the owner group and permissions; otherwise perform a dry run.",
        )

    def handle(self, *args, **options):
        user_model = get_user_model()
        email_field = user_model.get_email_field_name()
        username_field = user_model.USERNAME_FIELD
        lookup = {
            f"{email_field}__iexact": OWNER_EMAIL,
            f"{username_field}__iexact": OWNER_EMAIL,
        }
        matches = list(user_model._default_manager.filter(**lookup)[:2])
        if len(matches) != 1:
            raise CommandError(
                "Expected exactly one owner account matching the configured email and username. "
                "No permissions were changed."
            )

        owner = matches[0]
        profile = AdminAccountProfile.objects.filter(user=owner).first()
        if (
            owner.get_full_name().strip() != OWNER_NAME
            or profile is None
            or profile.role != OWNER_ROLE
            or not owner.is_active
            or not owner.is_staff
            or owner.is_superuser
        ):
            raise CommandError(
                "The account identity, Founder & CEO profile, or staff status did not verify. "
                "No permissions were changed."
            )

        group = Group.objects.filter(name=OWNER_GROUP).first()
        if group and group.user_set.exclude(pk=owner.pk).exists():
            raise CommandError(
                "The owner permission group has other members. No permissions were changed."
            )

        registered_models = sorted(
            (
                model
                for model in admin.site._registry
                if model._meta.app_label == "business"
            ),
            key=lambda model: model._meta.model_name,
        )
        if not registered_models:
            raise CommandError("No registered business admin modules were found.")

        permissions = set()
        for model in registered_models:
            model_admin = admin.site._registry[model]
            content_type = ContentType.objects.get_for_model(model)
            for action in ("view", "add", "change"):
                method_name = f"has_{action}_permission"
                method_owner = next(
                    cls
                    for cls in type(model_admin).__mro__
                    if method_name in cls.__dict__
                )
                if action != "view" and method_owner not in (BaseModelAdmin, ModelAdmin):
                    continue
                codename = f"{action}_{model._meta.model_name}"
                try:
                    permissions.add(
                        Permission.objects.get(
                            content_type=content_type,
                            codename=codename,
                        )
                    )
                except Permission.DoesNotExist as exc:
                    raise CommandError(
                        "A required business permission is missing. Run migrations first."
                    ) from exc

        view_permissions = [
            permission
            for permission in permissions
            if permission.codename.startswith("view_")
        ]
        if not options["apply"]:
            self.stdout.write(
                f"Dry run: verified owner account; would assign {len(permissions)} "
                f"non-delete permissions covering {len(registered_models)} registered business modules."
            )
            self.stdout.write("Run with --apply to make the change.")
            return

        with transaction.atomic():
            group, _ = Group.objects.get_or_create(name=OWNER_GROUP)
            group.permissions.set(permissions)
            owner.groups.add(group)

            verified_owner = user_model._default_manager.get(pk=owner.pk)
            missing = [
                permission.codename
                for permission in view_permissions
                if not verified_owner.has_perm(
                    f"{permission.content_type.app_label}.{permission.codename}"
                )
            ]
            if missing or verified_owner.is_superuser:
                raise CommandError(
                    "Owner permission verification failed; the transaction was rolled back."
                )

        self.stdout.write(
            self.style.SUCCESS(
                f"Granted {len(permissions)} non-delete permissions across "
                f"{len(registered_models)} business modules to the verified owner group."
            )
        )
