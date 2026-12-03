import base64
import datetime
import io
import json
import logging
import re
from collections.abc import Mapping, Sequence
from typing import Any

import matplotlib.category
import matplotlib.lines
import pandas
import seaborn
from django.conf import settings
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import Group, User
from django.core.exceptions import PermissionDenied
from django.forms import model_to_dict
from django.http import (
    FileResponse,
    Http404,
    HttpRequest,
    HttpResponse,
    HttpResponseBadRequest,
    HttpResponseForbidden,
    HttpResponseNotAllowed,
    HttpResponseNotFound,
    HttpResponseRedirect,
    JsonResponse,
)
from django.template import loader
from django.urls import reverse
from matplotlib.axes import Axes
from matplotlib.figure import Figure

from .forms import RegisterForm
from .management.commands.dashboard import get_dashboard_dataframes
from .models import Result, Scenario, Submission, Test
from .utils import (
    DESIGN_PRINCIPLES,
    UserScores,
    analyze_rule,
    format_rule_html,
    get_previous_and_next_user_scenarios,
    get_scores,
    get_user_handout,
    get_user_ordered_scenarios,
    is_scenario_unlocked,
    validate_rule,
)

# Minimum number of seconds between submissions that run tests. Checking a rule is not limited.
SUBMIT_RATE_LIMIT = 5
# Matches the maximum length of Submission.rule.
MAX_RULE_LENGTH = 4096

logger = logging.getLogger(__name__)


# Colors of the test results in charts, in the order in which they are stacked.
RESULT_COLORS = {
    Result.FAILURE: "#fc8d59",
    Result.WARNING: "#ffffbf",
    Result.SUCCESS: "#91bfdb",
    Result.ERROR: "#bdbdbd",
}


class AuthenticatedHttpRequest(HttpRequest):
    """The request of a view with `login_required`."""

    user: User  # type: ignore[assignment]


def figure_to_base64_svg(fig: Figure) -> str:
    buf = io.BytesIO()
    fig.savefig(buf, format="svg", bbox_inches="tight")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def plot_stacked_counts(
    ax: Axes,
    df: pandas.DataFrame,
    category: str,
    value: str,
    colors: Mapping[Any, str],
    sort_by: Sequence[Any],
) -> None:
    """Plot how often each value occurs for each category, as one stacked bar per category."""
    if df.empty:
        ax.text(0.5, 0.5, "No data yet", ha="center", transform=ax.transAxes)
        return

    # Values that never occur still need a column.
    counts = pandas.crosstab(df[category], df[value]).reindex(
        columns=pandas.Index(list(colors), name=value), fill_value=0
    )
    counts = counts.sort_values(list(sort_by), ascending=False)
    counts.plot.bar(color=dict(colors), ax=ax, stacked=True)


def get_false_positives(results: pandas.DataFrame, rules: pandas.Series) -> list[dict]:
    """Return the alerts in the Eve output of test results, grouped by flow and payload.

    The groups with the most alerts come first.
    """
    groups: dict[tuple[tuple, str], list[str]] = {}
    for rule_id, eve in zip(results["Rule ID"], results["Eve"], strict=True):
        for line in eve.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                # Not stored, e.g. because there were too many alerts.
                continue
            if event.get("event_type") != "alert":
                continue

            flow = event.get("flow", {})
            flow_tuple = (
                flow.get("start"),
                event.get("proto"),
                flow.get("src_ip"),
                flow.get("src_port"),
                flow.get("dest_ip"),
                flow.get("dest_port"),
            )
            group = groups.setdefault((flow_tuple, decode_payload(event)), [])
            group.append(rules[rule_id])

    return [
        {
            "flow_tuple": flow_tuple,
            "decoded_payload": decoded_payload,
            # Without duplicates, in order of appearance.
            "rules": list(dict.fromkeys(group)),
            "count": len(group),
        }
        for (flow_tuple, decoded_payload), group in sorted(
            groups.items(), key=lambda item: len(item[1]), reverse=True
        )
    ]


def decode_payload(event: dict[str, Any]) -> str:
    payload = event.get("payload")
    if payload is None:
        return "No payload"
    try:
        return base64.b64decode(payload).decode("utf-8")
    except ValueError:
        return f"Raw payload: {payload}"


def index(request: HttpRequest) -> HttpResponse:
    template = loader.get_template("main/index.html")
    context = {}

    return HttpResponse(template.render(context, request))


def register(request: HttpRequest) -> HttpResponse:
    if not getattr(settings, "REGISTRATION_ALLOWED", False):
        raise PermissionDenied("Registration is closed.")

    if request.user.is_authenticated:
        return HttpResponseRedirect("/")

    if request.method == "POST":
        form = RegisterForm(request.POST)
        if form.is_valid():
            user: User = form.save()

            user.groups.add(
                Group.objects.get_or_create(
                    name=getattr(settings, "REGISTRATION_LEADERBOARD_GROUP", None)
                )[0]
            )
            user.groups.add(
                Group.objects.get_or_create(
                    name=getattr(settings, "REGISTRATION_EXPERIMENT_GROUP", None)
                )[0]
            )

            user.save()

            login(request, user)
            return HttpResponseRedirect("/")
    else:
        form = RegisterForm()

    template = loader.get_template("main/register.html")
    context = {"form": form}

    return HttpResponse(template.render(context, request))


@login_required(login_url="/login")
def leaderboard(request: AuthenticatedHttpRequest) -> HttpResponse:
    template = loader.get_template("main/leaderboard.html")

    show_hidden = False
    if request.user.is_staff:
        show_hidden = True
    if request.user.groups.filter(name="Leaderboard - Hidden").exists():
        show_hidden = True

    if request.user.is_staff:
        users = User.objects.all()
    else:
        users = (
            User.objects.filter(
                groups__name__in=[
                    group.name
                    for group in request.user.groups.exclude(
                        name__in=["Leaderboard - Hidden"]
                    )
                    if group.name.startswith("Leaderboard - ")
                ]
            )
            .exclude(groups__name__in=["Leaderboard - Hide"])
            .union(User.objects.filter(pk=request.user.pk))
            .all()
        )

    scores = get_scores()
    processed_users = []
    for user in users:
        score, obtained_at, staff_score, staff_obtained_at = scores.get(
            user.pk, UserScores()
        )

        user_dict = {"name": user.username, "score": score, "obtained_at": obtained_at}
        if show_hidden:
            user_dict["staff_score"] = staff_score
            user_dict["staff_obtained_at"] = staff_obtained_at

        if request.user.is_staff or request.user.pk == user.pk or score > 0:
            processed_users.append(user_dict)

    if show_hidden:
        processed_users = sorted(
            processed_users, key=lambda user: user["staff_obtained_at"]
        )
        processed_users = sorted(
            processed_users, key=lambda user: user["staff_score"], reverse=True
        )
    else:
        processed_users = sorted(processed_users, key=lambda user: user["obtained_at"])
        processed_users = sorted(
            processed_users, key=lambda user: user["score"], reverse=True
        )

    context = {"show_hidden": show_hidden, "users": processed_users}

    return HttpResponse(template.render(context, request))


@login_required(login_url="/login")
def scenarios(request: AuthenticatedHttpRequest) -> HttpResponse:
    template = loader.get_template("main/scenarios.html")
    context = {
        "scenarios": [
            scenario
            for scenario in get_user_ordered_scenarios(request.user)
            if is_scenario_unlocked(request.user, scenario)
        ]
    }

    return HttpResponse(template.render(context, request))


@login_required(login_url="/login")
def scenario_first(request: AuthenticatedHttpRequest) -> HttpResponse:
    scenarios = get_user_ordered_scenarios(request.user)
    if not scenarios:
        return HttpResponseRedirect(reverse("main:scenarios"))

    return HttpResponseRedirect(reverse("main:scenario", args=[scenarios[0].pk]))


@login_required(login_url="/login")
def scenario(request: AuthenticatedHttpRequest, scenario_id: int) -> HttpResponse:
    try:
        scenario = Scenario.objects.get(pk=scenario_id)
    except Scenario.DoesNotExist:
        raise Http404("This scenario does not exist.") from None

    if not request.user.is_staff:
        if not is_scenario_unlocked(request.user, scenario):
            raise PermissionDenied("This scenario is still locked.")

    if request.user.is_staff:
        tests = Test.objects.filter(scenario=scenario).all()
    else:
        tests = Test.objects.filter(scenario=scenario, hidden=False).all()

    last_checked_rule = (
        Submission.objects.filter(scenario=scenario, user=request.user)
        .order_by("-submitted_at")
        .first()
    )
    if last_checked_rule is not None:
        last_checked_rule = last_checked_rule.rule

    last_submitted_rule = (
        Submission.objects.filter(
            scenario=scenario, user=request.user, check_only=False
        )
        .order_by("-submitted_at")
        .first()
    )
    if last_submitted_rule is not None:
        last_submitted_rule = last_submitted_rule.rule

    template = loader.get_template("main/scenario.html")
    context = {
        "scenario": scenario,
        "tests": tests,
        "last_checked_rule": last_checked_rule,
        "last_checked_rule_formatted": format_rule_html(last_checked_rule),
        "last_submitted_rule": last_submitted_rule,
        "last_submitted_rule_formatted": format_rule_html(last_submitted_rule),
        "is_staff": request.user.is_staff,
    }

    return HttpResponse(template.render(context, request))


@login_required(login_url="/login")
def scenario_test(
    request: AuthenticatedHttpRequest, scenario_id: int, test_id: int
) -> HttpResponse:
    try:
        scenario = Scenario.objects.get(pk=scenario_id)
    except Scenario.DoesNotExist:
        raise Http404("This scenario does not exist.") from None

    if not request.user.is_staff:
        if not is_scenario_unlocked(request.user, scenario):
            raise PermissionDenied("This scenario is still locked.")

    try:
        if request.user.is_staff:
            test = Test.objects.filter(scenario=scenario).get(pk=test_id)
        else:
            test = (
                Test.objects.filter(scenario=scenario, hidden=False)
                .all()
                .get(pk=test_id)
            )
    except Test.DoesNotExist:
        raise Http404("This test does not exist.") from None

    submission = (
        Submission.objects.filter(
            scenario=scenario, user=request.user, check_only=False
        )
        .order_by("-submitted_at")
        .first()
    )
    if submission is None:
        raise Http404("You have not submitted a rule for this scenario yet.")

    try:
        result = Result.objects.filter(test=test, submission=submission).get()
    except Result.DoesNotExist:
        raise Http404("There is no result for this test yet.") from None

    template = loader.get_template("main/scenario_test.html")
    context = {
        "scenario": scenario,
        "test": test,
        "last_submitted_rule": submission.rule,
        "last_submitted_rule_formatted": format_rule_html(submission.rule),
        "result": result,
        "yaml": list(result.yaml.split("\n")),
        "log": [line.strip() for line in result.log.split("\n") if line.strip() != ""],
        "eve": [line.strip() for line in result.eve.split("\n") if line.strip() != ""],
        "fast": [
            line.strip() for line in result.fast.split("\n") if line.strip() != ""
        ],
    }

    return HttpResponse(template.render(context, request))


@login_required(login_url="/login")
def submit(request: AuthenticatedHttpRequest, scenario_id: int) -> HttpResponse:
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    if "rule" not in request.POST:
        return HttpResponseBadRequest("Field `rule` missing")
    rule = request.POST["rule"]
    rule = rule.replace("“", '"').replace("”", '"')
    if len(rule) > MAX_RULE_LENGTH:
        return HttpResponseBadRequest(
            f"Rules may contain at most {MAX_RULE_LENGTH} characters."
        )

    try:
        scenario = Scenario.objects.get(pk=scenario_id)
    except Scenario.DoesNotExist:
        return HttpResponseNotFound("Scenario does not exist")

    if not request.user.is_staff:
        if not is_scenario_unlocked(request.user, scenario):
            return HttpResponseForbidden("Scenario is locked")

    user = request.user

    check_only = request.POST.get("check_only") == "true"

    # Only submissions that run tests are limited, so a rule can be submitted right after checking it.
    if not check_only:
        most_recent_submission = (
            Submission.objects.filter(scenario=scenario, user=user, check_only=False)
            .order_by("-submitted_at")
            .first()
        )
        if most_recent_submission is not None:
            seconds_since_last_submission = (
                datetime.datetime.now(tz=most_recent_submission.submitted_at.tzinfo)
                - most_recent_submission.submitted_at
            ).total_seconds()
            if seconds_since_last_submission < SUBMIT_RATE_LIMIT:
                return HttpResponse(
                    "Submissions are allowed at most once every {} seconds.".format(
                        SUBMIT_RATE_LIMIT
                    ),
                    status=429,
                )

    has_errors, output = validate_rule(rule)

    issues = analyze_rule(rule)

    submission = Submission(
        rule=rule,
        user=user,
        scenario=scenario,
        valid=not has_errors,
        suricata_output=output,
        check_only=check_only,
    )
    submission.check()
    submission.save()

    return JsonResponse(
        {
            "submission": model_to_dict(submission, exclude=["scenario", "user"]),
            "submitted_at": submission.submitted_at,
            "formatted": format_rule_html(rule),
            "has_errors": has_errors,
            "output": output,
            "issues": issues,
        }
    )


@login_required(login_url="/login")
def status(request: AuthenticatedHttpRequest, scenario_id: int) -> HttpResponse:
    if request.method != "GET":
        return HttpResponseNotAllowed(["GET"])

    try:
        scenario = Scenario.objects.get(pk=scenario_id)
    except Scenario.DoesNotExist:
        return HttpResponseNotFound("Scenario does not exist")

    if not request.user.is_staff:
        if not is_scenario_unlocked(request.user, scenario):
            return HttpResponseForbidden("Scenario is locked")

    user = request.user

    if request.user.is_staff:
        tests = scenario.tests.all()
    else:
        tests = scenario.tests.filter(hidden=False).all()

    submission = (
        Submission.objects.filter(
            user=user, scenario=scenario, valid=True, check_only=False
        )
        .order_by("-submitted_at")
        .first()
    )

    if submission is None:
        return JsonResponse(
            {
                "tests": [
                    model_to_dict(test, exclude=["pcap", "hidden"]) for test in tests
                ],
            },
        )
    rule = submission.rule

    if request.user.is_staff:
        results = Result.objects.filter(submission=submission).all()
    else:
        results = Result.objects.filter(submission=submission, test__hidden=False).all()

    last_updated = None
    if len(results) > 0:
        last_updated = max(result.generated_at for result in results)

    previous_scenario, next_scenario = get_previous_and_next_user_scenarios(
        request.user, scenario
    )

    return JsonResponse(
        {
            "submission": model_to_dict(submission, exclude=["scenario", "user"]),
            "submitted_at": submission.submitted_at,
            "formatted": format_rule_html(rule),
            "tests": [
                model_to_dict(test, exclude=["pcap", "hidden"]) for test in tests
            ],
            "results": [
                model_to_dict(result, exclude=["submission", "yaml", "log", "eve"])
                for result in results
            ],
            "last_updated": last_updated,
            "previous_scenario": (
                model_to_dict(previous_scenario, exclude=["details_pdf"])
                if previous_scenario
                else None
            ),
            "next_scenario": (
                model_to_dict(next_scenario, exclude=["details_pdf"])
                if next_scenario
                else None
            ),
            "next_scenario_unlocked": (
                is_scenario_unlocked(request.user, next_scenario)
                if next_scenario
                else None
            ),
        }
    )


@login_required(login_url="/login")
def handout(request: AuthenticatedHttpRequest) -> FileResponse:
    path = get_user_handout(request.user)
    if path is None:
        raise Http404("There is no handout available for you.")

    return FileResponse(path.open("rb"), as_attachment=True)


@login_required(login_url="/login")
def dashboard(request: AuthenticatedHttpRequest) -> HttpResponse:
    if not request.user.is_staff:
        raise PermissionDenied("The dashboard is only available to organizers.")

    result = get_dashboard_dataframes()

    if result is None:
        template = loader.get_template("main/dashboard_loading.html")
        context = {}
        return HttpResponse(template.render(context, request))
    participant_df, rule_df, result_df, change_df = result

    rule_errors = {}
    participant_errors = {}
    mapping = {}
    error_rule_mapping = {}

    for _, row in rule_df[~rule_df["Valid"]].iterrows():
        for raw_line in row["Suricata Output"].splitlines():
            line = raw_line

            line = re.compile(r"rule \d+").sub("rule []", line)
            line = re.compile(r"signature \".*\"($| from)").sub(
                r'signature "[]" \1', line
            )
            line = re.compile(r"from file .* at").sub("from file [] at", line)
            line = re.compile(r"line \d+").sub("line []", line)
            line = re.compile(r"parse error, .*").sub("parse error, []", line)
            line = re.compile(
                r"bad option value formatting \(possible missing semicolon\) for keyword (.*)\: .*"
            ).sub(
                r"bad option value formatting \(possible missing semicolon\) for keyword \1\: []",
                line,
            )
            line = re.compile(r"failed to parse (\w+) \".*\"").sub(
                r'failed to parse \1 "[]"', line
            )
            line = re.compile(r" \".*\" is not a valid").sub(
                r' "[]" is not a valid"', line
            )
            line = re.compile(r"unknown regex modifier '.*'").sub(
                r"unknown regex modifier '[]'", line
            )
            line = re.compile(r"Variable \".*\" ").sub(r'Variable "[]" ', line)
            line = re.compile(r"protocol \".*\" ").sub(r'protocol "[]" ', line)
            line = re.compile(r"sid value \d+ ").sub(r"sid value [] ", line)
            line = re.compile(r"invalid action \".*\" ").sub(
                r'invalid action "[]" ', line
            )
            line = re.compile(r"unknown rule keyword '.*'").sub(
                r"unknown rule keyword '[]'", line
            )

            if line in rule_errors:
                rule_errors[line] += 1
            else:
                rule_errors[line] = 1

            if line in participant_errors:
                if row["User ID"] not in participant_errors[line]:
                    participant_errors[line].append(row["User ID"])
            else:
                participant_errors[line] = [row["User ID"]]

            if line in error_rule_mapping:
                error_rule_mapping[line].append(row["Rule"])
            else:
                error_rule_mapping[line] = [row["Rule"]]

            if line in mapping:
                mapping[line].append(raw_line)
            else:
                mapping[line] = [raw_line]

    participant_errors = {k: len(v) for k, v in participant_errors.items()}

    temp_a = pandas.Series(participant_errors).sort_values(ascending=False).to_dict()
    temp_b = {
        error: pandas.Series(rules).unique().tolist()
        for error, rules in error_rule_mapping.items()
    }
    syntax_errors = {
        error: {"count": temp_a[error], "rules": temp_b[error]}
        for error in temp_a.keys()
    }

    df = rule_df[(rule_df["Final Best Submission During CTF"])]

    y_cols = [
        "Precision Visible",
        "Precision Invisible",
        "Recall Visible",
        "Recall Invisible",
    ]

    df = df.melt(
        id_vars=["Scenario", "User ID"],
        value_vars=y_cols,
        var_name="Performance Score Type",
        value_name="Performance Score",
    )

    for user_id in df["User ID"].unique():
        user_df = df[(df["User ID"] == user_id)]
        for scenario in df["Scenario"].unique():
            if scenario not in user_df["Scenario"].unique():
                df = pandas.concat(
                    [
                        df,
                        pandas.DataFrame(
                            [
                                {
                                    "Scenario": scenario,
                                    "User ID": user_id,
                                    "Performance Score Type": t,
                                    "Performance Score": 0.0,
                                }
                                for t in df["Performance Score Type"].unique()
                            ]
                        ),
                    ],
                    ignore_index=True,
                )

    fig = Figure(figsize=(8, 4))
    ax = fig.subplots()

    palette = seaborn.color_palette()

    seaborn.boxplot(
        df,
        x="Performance Score Type",
        y="Performance Score",
        hue="Scenario",
        ax=ax,
        gap=0.1,
        medianprops={"linewidth": 3},
    )

    custom_lines = [
        matplotlib.lines.Line2D([0], [0], color=palette[i], lw=4)
        for i in range(df["Scenario"].nunique())
    ]
    custom_labels = [f"{y_col} - Median" for y_col in df["Scenario"].unique()]
    ax.legend(
        custom_lines, custom_labels, loc="upper right", bbox_to_anchor=(0.85, 0.85)
    )

    image_boxplot_precision_recall_base64 = figure_to_base64_svg(fig)

    template = loader.get_template("main/dashboard_classroom.html")
    context = {
        "syntax_errors": syntax_errors,
        "image_boxplot_precision_recall_base64": image_boxplot_precision_recall_base64,
        "scenarios": Scenario.objects.all(),
    }

    return HttpResponse(template.render(context, request))


@login_required(login_url="/login")
def dashboard_scenario(
    request: AuthenticatedHttpRequest, scenario_id: int
) -> HttpResponse:
    if not request.user.is_staff:
        raise PermissionDenied("The dashboard is only available to organizers.")

    try:
        scenario_model = Scenario.objects.get(pk=scenario_id)
    except Scenario.DoesNotExist:
        raise Http404("This scenario does not exist.") from None

    result = get_dashboard_dataframes()

    if result is None:
        template = loader.get_template("main/dashboard_loading.html")
        context = {}
        return HttpResponse(template.render(context, request))
    participant_df, rule_df, result_df, change_df = result

    best_submissions = rule_df.index[rule_df["Final Best Submission During CTF"]]
    scenario_df = result_df[
        result_df["Rule ID"].isin(best_submissions)
        & (result_df["Scenario"] == scenario_model.title)
    ]
    # Show the tests that most need attention first.
    scenario_df = scenario_df.assign(
        Priority=scenario_df["Result"].map(
            {Result.FAILURE: 0, Result.ERROR: 0, Result.WARNING: 1, Result.SUCCESS: 2}
        )
    ).sort_values(["Priority", "Test Hidden", "Test Malicious", "Test"])

    fig = Figure(figsize=(16, 4))
    ax = fig.subplots()

    plot_df = scenario_df.assign(
        Test=scenario_df["Test"]
        + "\n("
        + scenario_df["Test Hidden"].map({True: "Hidden", False: "Visible"})
        + " "
        + scenario_df["Test Malicious"].map({True: "Malicious", False: "Benign"})
        + ")"
    )
    plot_stacked_counts(
        ax,
        plot_df,
        "Test",
        "Result",
        RESULT_COLORS,
        sort_by=[Result.SUCCESS, Result.WARNING, Result.FAILURE],
    )

    ax.set_xticks(ax.get_xticks())
    ax.set_xticklabels(ax.get_xticklabels(), rotation=45, ha="right")

    ax.set_yticks(range(scenario_df["User ID"].nunique() + 1))

    image_tests_success_failure_base64 = figure_to_base64_svg(fig)

    scenario_rule_df = rule_df[rule_df.index.isin(scenario_df["Rule ID"])]
    issues = scenario_rule_df["Design Principle Issues"]
    inadhering = {
        desc: issues.str.contains(code, regex=False)
        for code, desc in DESIGN_PRINCIPLES.items()
    }

    fig = Figure(figsize=(8, 4))
    ax = fig.subplots()

    plot_df = pandas.DataFrame(
        [
            (desc.replace(" ", "\n"), issue)
            for desc, mask in inadhering.items()
            for issue in mask
        ],
        columns=["Principle", "Issue"],
    )
    plot_stacked_counts(
        ax,
        plot_df,
        "Principle",
        "Issue",
        {False: "#91bfdb", True: "#fc8d59"},
        sort_by=[False, True],
    )

    ax.set_xticks(ax.get_xticks())
    ax.set_xticklabels(ax.get_xticklabels(), rotation=0, ha="center")

    image_design_principle_adherence_base64 = figure_to_base64_svg(fig)

    inadhering_rules = {
        desc: scenario_rule_df.loc[mask, "Rule"].unique().tolist()
        for desc, mask in inadhering.items()
    }

    tests_fps = {
        test: get_false_positives(
            scenario_df[scenario_df["Test"] == test], rule_df["Rule"]
        )
        for test in scenario_df.loc[~scenario_df["Test Malicious"], "Test"].unique()
    }

    df = participant_df[participant_df["Participated"]]
    x_col = "User ID"
    y_cols = ["Best Overall Precision During CTF", "Best Overall Recall During CTF"]

    fig = Figure(figsize=(16, 4))
    ax = fig.subplots()

    # df[x_col] = [str(x) for x in range(len(df.index))]
    df = df.reset_index()

    palette = seaborn.color_palette()

    df_plot = df.melt(
        id_vars=["User ID"],
        value_vars=y_cols,
        var_name="Performance Score Type",
        value_name="Performance Score",
    )

    seaborn.barplot(
        df_plot,
        x=x_col,
        y="Performance Score",
        hue="Performance Score Type",
        ax=ax,
        alpha=0.3,
    )

    for i, y_col in enumerate(y_cols):
        seaborn.lineplot(
            x=[-1, len(df.index)],
            y=df[y_col].mean(),
            ax=ax,
            color=palette[i],
            label=y_col + " - Median",
            linestyle="--",
        )

    custom_lines = [
        matplotlib.lines.Line2D([0], [0], color=palette[i], lw=4)
        for i in range(len(y_cols))
    ] + [
        matplotlib.lines.Line2D([0], [0], color=palette[i], lw=1, linestyle="--")
        for i in range(len(y_cols))
    ]
    custom_labels = y_cols + [f"{y_col} - Mean" for y_col in y_cols]
    ax.legend(custom_lines, custom_labels)

    image_participant_performance_base64 = figure_to_base64_svg(fig)

    template = loader.get_template("main/dashboard_scenario.html")
    context = {
        "scenario": scenario_model,
        "image_tests_success_failure_base64": image_tests_success_failure_base64,
        "image_design_principle_adherence_base64": image_design_principle_adherence_base64,
        "inadhering_rules": inadhering_rules,
        "tests_fps": tests_fps,
        "image_participant_performance_base64": image_participant_performance_base64,
        "users": User.objects.filter(id__in=scenario_df["User ID"].unique()).all(),
    }

    return HttpResponse(template.render(context, request))


@login_required(login_url="/login")
def dashboard_scenario_user(
    request: AuthenticatedHttpRequest, scenario_id: int, user_id: int
) -> HttpResponse:
    if not request.user.is_staff:
        raise PermissionDenied("The dashboard is only available to organizers.")

    try:
        scenario_model = Scenario.objects.get(pk=scenario_id)
    except Scenario.DoesNotExist:
        raise Http404("This scenario does not exist.") from None

    try:
        user_model = User.objects.get(pk=user_id)
    except User.DoesNotExist:
        raise Http404("This user does not exist.") from None

    result = get_dashboard_dataframes()

    if result is None:
        template = loader.get_template("main/dashboard_loading.html")
        context = {}
        return HttpResponse(template.render(context, request))
    participant_df, rule_df, result_df, change_df = result

    x_col = (
        "Normalized Scenario Progression Towards Final Valid Submitted Rule During CTF"
    )
    y_cols = ["Precision", "Recall"]

    user_rules = rule_df[
        rule_df["Valid"]
        & (rule_df["Scenario"] == scenario_model.title)
        & (rule_df["User ID"] == user_model.pk)
    ]

    fig = Figure(figsize=(8, 6))
    axs = fig.subplots(
        nrows=2,
        ncols=2,
        gridspec_kw={
            "width_ratios": [5, 1],
            "height_ratios": [1, 5],
            "wspace": 0.05,
            "hspace": 0.05,
        },
        sharex=False,
        sharey=False,
    )

    axs[0, 1].remove()

    # Plot performance on top
    for y_col in y_cols:
        seaborn.lineplot(user_rules, x=x_col, y=y_col, label=y_col, ax=axs[0, 0])

    # Plot changes in the main window
    single_rules = user_rules[~user_rules["Multiple Rules"]]
    plot_df = change_df[change_df["Next Rule ID"].isin(single_rules.index)]
    plot_df = plot_df.assign(**{x_col: plot_df["Next Rule ID"].map(rule_df[x_col])})

    str_category_converter = matplotlib.category.StrCategoryConverter()
    change_freqs = plot_df["Field"].value_counts(normalize=True).sort_values()
    unit_data = matplotlib.category.UnitData(change_freqs.index)
    for _, row in plot_df.iterrows():
        color = "black"
        marker = "."
        if row["Change Type"] == "Added":
            color = "green"
            marker = "1"
        if row["Change Type"] == "Modified":
            color = "orange"
            marker = "2"
        if row["Change Type"] == "Removed":
            color = "red"
            marker = "3"

        axs[1, 0].plot(
            row[x_col],
            str_category_converter.convert(
                row["Field"], unit=unit_data, axis=axs[1, 0]
            ),
            marker=marker,
            markersize=15,
            markeredgewidth=2,
            markerfacecolor=color,
            markeredgecolor=color,
            alpha=0.75,
        )

    x0 = 0.0
    x1 = None
    for _, row in user_rules.iterrows():
        if row["Multiple Rules"]:
            if x1 is None:
                x1 = row[x_col]
        else:
            if x1 is not None:
                axs[1, 0].axvspan(x0, x1, color="grey", alpha=0.2)
                x1 = None
            x0 = row[x_col]

    axisinfo = str_category_converter.axisinfo(unit_data, axs[1, 0])
    axs[1, 0].yaxis.set_major_locator(axisinfo.majloc)
    axs[1, 0].yaxis.set_major_formatter(axisinfo.majfmt)

    # Plot density of changes on the side
    axs[1, 1].yaxis.set_major_locator(axisinfo.majloc)
    axs[1, 1].yaxis.set_major_formatter(axisinfo.majfmt)
    axs[1, 1].barh(change_freqs.index, change_freqs.values)

    # Limit x-axis
    axs[0, 0].set_xlim(-0.01, 1.01)
    axs[1, 0].set_xlim(-0.01, 1.01)

    # Limit y-axis
    axs[0, 0].set_ylim(-0.01, 1.01)

    # Drop labels on the top right
    axs[0, 0].set_xlabel(None)
    axs[0, 0].set_xticklabels([])
    axs[1, 1].set_yticklabels([])

    # Set label on main plot
    axs[1, 0].set_xlabel(x_col)

    # Move legend
    axs[0, 0].legend(loc="upper left", bbox_to_anchor=(1, 1))

    rules = user_rules["Rule"].tolist()

    image_engineering_process_base64 = figure_to_base64_svg(fig)

    template = loader.get_template("main/dashboard_scenario_user.html")
    context = {
        "scenario": scenario_model,
        "participant": user_model,
        "image_engineering_process_base64": image_engineering_process_base64,
        "rules": rules,
    }

    return HttpResponse(template.render(context, request))
