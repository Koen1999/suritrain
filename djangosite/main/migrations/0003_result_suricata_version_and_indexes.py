from typing import Any

from django.conf import settings
from django.db import migrations, models


def delete_duplicate_results(apps: Any, schema_editor: Any) -> None:  # noqa: ARG001
    """Keep only the latest result of each test of a submission, as required by the new constraint."""
    Result = apps.get_model("main", "Result")
    latest = (
        Result.objects.order_by()
        .values("submission", "test")
        .annotate(latest=models.Max("pk"))
        .values("latest")
    )
    Result.objects.exclude(pk__in=latest).delete()


class Migration(migrations.Migration):

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ("main", "0002_delete_userpreferences"),
    ]

    operations = [
        migrations.AddField(
            model_name="result",
            name="suricata_version",
            field=models.CharField(blank=True, default="", max_length=64),
        ),
        migrations.AddIndex(
            model_name="submission",
            index=models.Index(
                fields=["user", "scenario", "submitted_at"],
                name="submission_user_scenario",
            ),
        ),
        migrations.AddIndex(
            model_name="submission",
            index=models.Index(
                fields=["tested", "valid", "check_only"], name="submission_tested"
            ),
        ),
        migrations.RunPython(delete_duplicate_results, migrations.RunPython.noop),
        migrations.AddConstraint(
            model_name="result",
            constraint=models.UniqueConstraint(
                fields=("submission", "test"), name="unique_result_submission_test"
            ),
        ),
    ]
