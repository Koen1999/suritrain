import django.core.validators
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("main", "0003_result_suricata_version_and_indexes"),
    ]

    operations = [
        migrations.AlterField(
            model_name="scenario",
            name="title",
            field=models.CharField(
                max_length=128,
                validators=[
                    django.core.validators.RegexValidator(
                        "^[ -~]+\\Z",
                        "Scenario titles may only contain ASCII characters.",
                    )
                ],
            ),
        ),
    ]
