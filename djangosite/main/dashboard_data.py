"""Builds the dataframes shown on the dashboard from the submissions and their test results.

Only contains the data that the dashboard views use. Submissions and results are loaded with a fixed
number of queries, so that refreshing the dashboard stays fast when there are many submissions.
"""

import difflib
import logging
import re
from collections.abc import Iterable
from typing import Optional

import idstools.rule
import numpy
import pandas
import suricata_check
from django.contrib.auth.models import User
from django.db.models import Count, Q

from .models import Result, Scenario, Submission
from .utils import DESIGN_PRINCIPLE_CHECKERS

logger = logging.getLogger(__name__)

logging.getLogger("suricata_check").setLevel(logging.ERROR)

# Result statuses of malicious tests that raised an alert and of benign tests that did not.
MALICIOUS_DETECTED = (Result.SUCCESS, Result.WARNING)
BENIGN_PASSED = (Result.SUCCESS,)

Change = tuple[str, Optional[str]]
Modification = tuple[str, Optional[str], Optional[str]]


class InsufficientDataError(Exception):
    """Raised when there are no participants or submissions to build the dataframes from."""


def get_dataframes() -> (
    tuple[pandas.DataFrame, pandas.DataFrame, pandas.DataFrame, pandas.DataFrame]
):
    """Return the participant, rule, result, and change dataframes.

    - participant: one row per user, with their overall precision and recall.
    - rule: one row per checked or submitted rule.
    - result: one row per test result of the final best submission of each user for each scenario.
    - change: one row per option that was added, removed, or modified between consecutive rules.
    """
    user_ids = list(User.objects.order_by("id").values_list("id", flat=True))
    if not user_ids:
        raise InsufficientDataError("No participants found in the database.")

    rule_df = get_rules()
    add_performance(rule_df)
    add_progression(rule_df)
    rule_df["Design Principle Issues"] = rule_df["Rule"].map(
        {rule: get_design_principle_issues(rule) for rule in rule_df["Rule"].unique()}
    )
    rule_df["Multiple Rules"] = rule_df["Valid"] & ~rule_df["Rule"].map(is_single_rule)

    result_df = get_results(rule_df.index[rule_df["Final Best Submission During CTF"]])
    participant_df = get_participants(user_ids, rule_df, result_df)
    change_df = get_changes(rule_df)

    rule_df = rule_df.drop(columns=["check_only", "submitted_at"])

    return participant_df, rule_df, result_df, change_df


def get_rules() -> pandas.DataFrame:
    """Return all rules in the order in which they were checked or submitted."""
    columns = {
        "id": "Rule ID",
        "user_id": "User ID",
        "scenario__title": "Scenario",
        "rule": "Rule",
        "valid": "Valid",
        "suricata_output": "Suricata Output",
        "check_only": "check_only",
        "submitted_at": "submitted_at",
    }
    rule_df = pandas.DataFrame(
        list(Submission.objects.order_by("submitted_at", "id").values(*columns))
    )
    if rule_df.empty:
        raise InsufficientDataError("No submissions found for the participants.")

    return rule_df.rename(columns=columns).set_index("Rule ID")


def add_performance(rule_df: pandas.DataFrame) -> None:
    """Add the precision and recall of each rule, and mark the best submissions."""
    results = pandas.DataFrame(
        list(
            Result.objects.order_by().values_list(
                "submission_id", "status", "test__expected", "test__hidden"
            )
        ),
        columns=["Rule ID", "Result", "Malicious", "Hidden"],
    ).astype({"Malicious": bool, "Hidden": bool})

    # Rules without results for all visible tests are not (fully) tested, and have no performance yet.
    visible_tests = dict(
        Scenario.objects.order_by()
        .annotate(n_visible_tests=Count("test", filter=Q(test__hidden=False)))
        .values_list("title", "n_visible_tests")
    )
    visible_results = results.loc[~results["Hidden"], "Rule ID"].value_counts()
    visible_results = visible_results.reindex(rule_df.index, fill_value=0)
    tested = (visible_results > 0) & (
        visible_results == rule_df["Scenario"].map(visible_tests)
    )

    # Tests that could not be graded say nothing about the rule.
    results = results[results["Result"] != Result.ERROR]

    # Recall: share of malicious tests that alerted. Precision: share of benign tests without alerts.
    # Both are NaN when a scenario has no tests of the relevant kind (e.g. no hidden benign tests).
    for suffix, tests in (
        ("", results),
        (" Visible", results[~results["Hidden"]]),
        (" Invisible", results[results["Hidden"]]),
    ):
        for metric, passed_statuses, relevant in (
            ("Recall", MALICIOUS_DETECTED, tests[tests["Malicious"]]),
            ("Precision", BENIGN_PASSED, tests[~tests["Malicious"]]),
        ):
            passed = relevant["Result"].isin(passed_statuses).astype(float)
            fraction = passed.groupby(relevant["Rule ID"]).mean()
            rule_df[metric + suffix] = fraction.reindex(rule_df.index).where(tested)

    f1 = (
        2
        * (rule_df["Precision"] * rule_df["Recall"])
        / (rule_df["Precision"] + rule_df["Recall"] + 1e-10)
    ).round(2)

    # The last of the submissions with the highest F1 score, if any has a score above zero.
    rule_df["Final Best Submission During CTF"] = False
    for _, scores in f1.groupby([rule_df["User ID"], rule_df["Scenario"]]):
        if scores.max() > 0:
            rule_df.loc[scores[::-1].idxmax(), "Final Best Submission During CTF"] = (
                True
            )


def add_progression(rule_df: pandas.DataFrame) -> None:
    """Add how far along the user was when checking or submitting each rule.

    This is the time worked on the scenario, relative to the time worked when submitting the final
    valid rule. NaN when there is no such rule.
    """
    seconds_worked = pandas.Series(numpy.nan, index=rule_df.index)
    for _, user_rules in rule_df.groupby("User ID"):
        for scenario in user_rules["Scenario"].unique():
            seconds_worked.update(get_seconds_worked(user_rules, scenario))

    is_final_candidate = rule_df["Valid"] & ~rule_df["check_only"]
    # Rules are in chronological order, so the time worked on a scenario never decreases.
    final_seconds_worked = (
        seconds_worked.where(is_final_candidate)
        .groupby([rule_df["User ID"], rule_df["Scenario"]])
        .transform("max")
    )
    rule_df[
        "Normalized Scenario Progression Towards Final Valid Submitted Rule During CTF"
    ] = seconds_worked / final_seconds_worked.where(final_seconds_worked > 0)


def get_seconds_worked(user_rules: pandas.DataFrame, scenario: str) -> pandas.Series:
    """Return the seconds a user had worked on a scenario when checking or submitting its rules.

    The time between two rules counts when the user worked on the scenario for either of them.
    """
    seconds_worked: dict[int, float] = {}
    seconds = 0.0
    previous_submitted_at = None
    was_working_on_scenario = False
    for rule_id, rule_scenario, submitted_at in zip(
        user_rules.index,
        user_rules["Scenario"],
        user_rules["submitted_at"],
        strict=True,
    ):
        is_working_on_scenario = rule_scenario == scenario
        if previous_submitted_at is not None and (
            is_working_on_scenario or was_working_on_scenario
        ):
            seconds += (submitted_at - previous_submitted_at).total_seconds()
        if is_working_on_scenario:
            seconds_worked[rule_id] = seconds
        previous_submitted_at = submitted_at
        was_working_on_scenario = is_working_on_scenario

    return pandas.Series(seconds_worked)


def get_design_principle_issues(rule: str) -> str:
    """Return the comma-separated codes of the design principles that a rule does not adhere to."""
    try:
        parsed_rule = suricata_check.rule.parse(rule.replace("\\\n", " ").strip())
        if parsed_rule is None:
            return ""
        issues = suricata_check.analyze_rule(
            parsed_rule,
            checkers=suricata_check.get_checkers(include=(DESIGN_PRINCIPLE_CHECKERS,)),
        ).issues
    except suricata_check.utils.checker_typing.InvalidRuleError:
        return ""
    except Exception:
        logger.exception("Failed to analyze rule: %s", rule)
        return ""

    return ",".join(sorted(issue.code for issue in issues))


def get_results(rule_ids: Iterable[int]) -> pandas.DataFrame:
    columns = {
        "id": "Result ID",
        "status": "Result",
        "eve": "Eve",
        "test__title": "Test",
        "test__scenario__title": "Scenario",
        "test__hidden": "Test Hidden",
        "test__expected": "Test Malicious",
        "submission__user_id": "User ID",
        "submission_id": "Rule ID",
    }
    return (
        pandas.DataFrame(
            list(
                Result.objects.filter(submission_id__in=list(rule_ids))
                .order_by(
                    "submission__submitted_at",
                    "test__hidden",
                    "-test__expected",
                    "test__title",
                )
                .values(*columns)
            ),
            columns=list(columns),
        )
        .rename(columns=columns)
        .set_index("Result ID")
    )


def get_participants(
    user_ids: list[int], rule_df: pandas.DataFrame, result_df: pandas.DataFrame
) -> pandas.DataFrame:
    """Return the overall performance of each user, based on their final best submissions."""
    participant_df = pandas.DataFrame(index=pandas.Index(user_ids, name="User ID"))
    participant_df["Participated"] = participant_df.index.isin(rule_df["User ID"])

    def count(mask: pandas.Series) -> pandas.Series:
        counts = result_df.loc[mask, "User ID"].value_counts()
        return counts.reindex(participant_df.index, fill_value=0)

    malicious = result_df["Test Malicious"].astype(bool)
    true_positives = count(malicious & result_df["Result"].isin(MALICIOUS_DETECTED))
    false_negatives = count(malicious & (result_df["Result"] == Result.FAILURE))
    false_positives = count(~malicious & (result_df["Result"] == Result.FAILURE))

    participant_df["Best Overall Precision During CTF"] = (
        true_positives / (true_positives + false_positives + 1e-10)
    ).round(2)
    participant_df["Best Overall Recall During CTF"] = (
        true_positives / (true_positives + false_negatives + 1e-10)
    ).round(2)

    return participant_df


def get_changes(rule_df: pandas.DataFrame) -> pandas.DataFrame:
    """Return the changes between consecutive rules of each user for each scenario."""
    changes = []
    single_rules = rule_df[rule_df["Valid"] & ~rule_df["Multiple Rules"]]
    for _, rules in single_rules.groupby(["Scenario", "User ID"]):
        previous_rule = None
        for rule_id, raw_rule in rules["Rule"].items():
            rule = raw_rule.replace("\\\n", "")
            added, removed, modified = get_option_changes(previous_rule, rule)
            for change_type, fields in (
                ("Added", added),
                ("Removed", removed),
                ("Modified", modified),
            ):
                changes += [(change_type, field[0], rule_id) for field in fields]
            previous_rule = rule

    return pandas.DataFrame(changes, columns=["Change Type", "Field", "Next Rule ID"])


def is_single_rule(rule: str) -> bool:
    try:
        return idstools.rule.parse(rule.replace("\\\n", "").strip()) is not None
    except Exception:
        return False


def get_rule_parts(rule: Optional[str]) -> Optional[list[str]]:
    """Split a rule into its labelled header fields and options.

    Returns None for rules that cannot be parsed, such as multiple rules at once.
    """
    if rule is None:
        return []

    if not is_single_rule(rule):
        return None

    match = re.match(
        r"^\s*(\w+)\s+([\w\-]+)\s+([\w\$\_\[\]\,\!\.\/ ]+)\s+([\w\$\_\[\]\,\!\: ]+)\s+[-<>]+\s+([\w\$\_\[\]\,\!\.\/ ]+)\s+([\w\$\_\[\]\,\!\: ]+)\s+\((.+)\)\s*$",  # noqa: E501
        rule,
    )
    if match is None:
        logger.warning("Failed to extract rule parts from rule: %s", rule)
        return []

    *header, raw_options = match.groups()

    options: list[str] = []
    for i, split in enumerate(re.split(r"((?!\\).);", raw_options)):
        if i % 2 == 1:
            # The last character of the option, which the regular expression splits off.
            options[-1] += split
        elif split.strip() != "":
            options.append(split)

    labels = ("action", "protocol", "src_ip", "src_port", "dst_ip", "dst_port")
    return [
        f"{label}:{field.strip()}" for label, field in zip(labels, header, strict=True)
    ] + [option.strip() for option in options]


def get_option_changes(
    previous_rule: Optional[str], next_rule: str
) -> tuple[list[Change], list[Change], list[Modification]]:
    """Return the fields that were added, removed, and modified between two rules."""
    previous_rule_parts = get_rule_parts(previous_rule)
    next_rule_parts = get_rule_parts(next_rule)

    if previous_rule_parts is None or next_rule_parts is None:
        return [], [], []

    added_fields: list[Change] = []
    removed_fields: list[Change] = []
    modified_fields: list[Modification] = []
    # Sorting places all added fields before the removed ones.
    for line in sorted(difflib.ndiff(previous_rule_parts, next_rule_parts)):
        if not line.startswith(("+ ", "- ")):
            continue

        name, *values = line[2:].split(":")
        name = name.strip()
        value = "".join(values).strip() if values else None

        if line.startswith("+ "):
            if name != "":
                added_fields.append((name, value))
            continue

        # A field that was both removed and added is a modified field.
        added_field = next((field for field in added_fields if field[0] == name), None)
        if added_field is None:
            removed_fields.append((name, value))
        else:
            added_fields.remove(added_field)
            if value != added_field[1]:
                modified_fields.append((name, value, added_field[1]))

    return added_fields, removed_fields, modified_fields
