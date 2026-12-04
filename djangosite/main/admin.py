from typing import Any

from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as DefaultUserAdmin
from django.contrib.auth.models import User
from django.contrib.auth.validators import ASCIIUsernameValidator
from django.db import router
from django.db.models import Field, Model
from django.db.models.deletion import Collector
from django.db.models.query import QuerySet
from django.forms import Field as FormField
from django.http import HttpRequest

from .models import Pcap, Result, Scenario, Submission, Test
from .utils import validate_rule


class DeletionSummaryMixin:
    """Summarize a deletion with the number of objects, instead of listing every related object.

    By default, the admin loads all related objects to list them, including the full Suricata output
    of each result. That takes gigabytes of memory when deleting users with many submissions.
    """

    MAX_LISTED = 100

    def get_deleted_objects(
        self, objs: Any, request: HttpRequest
    ) -> tuple[list[str], dict[str, int], set[str], list[str]]:
        n_selected = len(objs)
        if n_selected == 0:
            return [], {}, set(), []

        collector = Collector(using=router.db_for_write(type(objs[0])), origin=objs)
        collector.collect(objs)
        counts: dict[type[Model], int] = {
            model: len(instances) for model, instances in collector.data.items()
        }
        for queryset in collector.fast_deletes:
            counts[queryset.model] = counts.get(queryset.model, 0) + queryset.count()
        counts = {model: count for model, count in counts.items() if count > 0}

        perms_needed = {
            str(model._meta.verbose_name)
            for model in counts
            if admin.site.is_registered(model)
            and not admin.site.get_model_admin(model).has_delete_permission(request)
        }

        listed = [str(obj) for obj in objs[: self.MAX_LISTED]]
        if n_selected > self.MAX_LISTED:
            listed.append(f"... and {n_selected - self.MAX_LISTED} more")

        return (
            listed,
            {str(model._meta.verbose_name_plural): n for model, n in counts.items()},
            perms_needed,
            [],
        )


@admin.action(description="Test submissions again")
def mark_for_testing(
    modeladmin, request, queryset: QuerySet["Submission"]  # noqa: ANN001, ARG001
) -> None:
    Result.objects.filter(submission__in=queryset).delete()
    queryset.update(tested=False)


@admin.action(description="Check submission validity and collect Suricata output")
def check_validity(
    modeladmin, request, queryset: QuerySet["Submission"]  # noqa: ANN001, ARG001
) -> None:
    for submission in queryset:
        has_errors, output = validate_rule(submission.rule)
        submission.valid = not has_errors
        submission.suricata_output = output
        submission.save()


admin.site.unregister(User)


@admin.register(User)
class UserAdmin(DeletionSummaryMixin, DefaultUserAdmin):
    def formfield_for_dbfield(
        self, db_field: Field, request: HttpRequest, **kwargs: Any
    ) -> FormField | None:
        field = super().formfield_for_dbfield(db_field, request, **kwargs)
        if db_field.name == "username" and field is not None:
            field.validators.append(ASCIIUsernameValidator())
        return field


@admin.register(Pcap)
class PcapAdmin(DeletionSummaryMixin, admin.ModelAdmin):
    list_display = ("title",)


@admin.register(Test)
class TestAdmin(DeletionSummaryMixin, admin.ModelAdmin):
    list_display = (
        "scenario",
        "expected",
        "hidden",
        "title",
    )
    list_filter = ["scenario", "expected", "hidden"]


@admin.register(Scenario)
class ScenarioAdmin(DeletionSummaryMixin, admin.ModelAdmin):
    list_display = ("title", "ordering_priority")


@admin.register(Submission)
class SubmissionAdmin(DeletionSummaryMixin, admin.ModelAdmin):
    readonly_fields = ("score", "hidden_score")
    list_display = (
        "scenario",
        "user",
        "rule",
        "valid",
        "submitted_at",
        "check_only",
        "tested",
        "score",
        "hidden_score",
    )
    list_filter = ["user", "scenario", "valid", "check_only", "tested"]
    search_fields = ["rule"]
    actions = [mark_for_testing, check_validity]


@admin.register(Result)
class ResultAdmin(DeletionSummaryMixin, admin.ModelAdmin):
    list_display = (
        "test__scenario",
        "test",
        "submission__user",
        "submission__rule",
        "status",
        "score",
        "submission__submitted_at",
        "n_alerts",
        "suricata_version",
    )
    list_filter = [
        "test__scenario",
        "test",
        "submission__user",
        "status",
        "test__expected",
        "test__hidden",
        "suricata_version",
    ]

    def get_queryset(self, request: HttpRequest) -> QuerySet[Result]:
        # These are large and only needed on the page of a single result, which loads them on access.
        return super().get_queryset(request).defer("yaml", "log", "eve", "fast")
