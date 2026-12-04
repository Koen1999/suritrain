import logging
import os
import tempfile
import time
from typing import Optional

import pandas
from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import close_old_connections

from ...dashboard_data import InsufficientDataError, get_dataframes

DASHBOARD_DIR = "dumps/dashboard"
DATAFRAME_NAMES = ("participant", "rule", "result", "change")

logger = logging.getLogger(__name__)


def write_parquet_atomically(df: pandas.DataFrame, path: str) -> None:
    """Write to a temporary file in the same directory, then atomically replace `path`.

    This prevents the web workers from reading a partially written file.
    """
    directory = os.path.dirname(path) or "."
    fd, tmp_path = tempfile.mkstemp(dir=directory, suffix=".parquet.tmp")
    os.close(fd)
    try:
        df.to_parquet(tmp_path)
        # Only the owner can read temporary files, but the web workers run as a different user.
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except BaseException:
        os.remove(tmp_path)
        raise


class Command(BaseCommand):
    help = "Periodically rebuilds the data shown on the dashboard."

    def handle(self, *args, **options) -> None:  # noqa: ANN002, ANN003, ARG002
        os.makedirs(DASHBOARD_DIR, exist_ok=True)

        if settings.DISABLE_DASHBOARD:
            logger.info("The dashboard is disabled (DISABLE_DASHBOARD).")
            return

        while True:
            close_old_connections()
            try:
                dataframes = get_dataframes()
            except InsufficientDataError as e:
                logger.info("Not enough data to build the dashboard yet: %s", e)
            except Exception:
                logger.exception("Failed to build the dashboard data")
            else:
                for name, df in zip(DATAFRAME_NAMES, dataframes, strict=True):
                    write_parquet_atomically(
                        df, os.path.join(DASHBOARD_DIR, f"{name}.parquet")
                    )

            time.sleep(settings.DASHBOARD_REFRESH_SECONDS)


def get_dashboard_dataframes() -> (
    Optional[
        tuple[pandas.DataFrame, pandas.DataFrame, pandas.DataFrame, pandas.DataFrame]
    ]
):
    try:
        participant_df, rule_df, result_df, change_df = (
            pandas.read_parquet(os.path.join(DASHBOARD_DIR, f"{name}.parquet"))
            for name in DATAFRAME_NAMES
        )
    except FileNotFoundError:
        return None

    return participant_df, rule_df, result_df, change_df
