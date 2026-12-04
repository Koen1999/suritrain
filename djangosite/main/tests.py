"""Basic tests that check whether the pages are accessible and the main actions work."""

import base64
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from unittest import mock

import pandas
from django.contrib.admin.helpers import ACTION_CHECKBOX_NAME
from django.contrib.auth.models import Group, User
from django.core.files.base import ContentFile
from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from .dashboard_data import get_dataframes
from .management.commands.dashboard import write_parquet_atomically
from .models import Pcap, Result, Scenario, Submission, Test
from .service import TestService, grade
from .utils import get_scores, get_suricata_docs_url, get_suricata_version

RULE = 'alert tcp any any -> any any (msg:"Test"; content:"test"; sid:1; rev:1;)'


class PlatformTests(TestCase):
    def setUp(self) -> None:
        # Cached by the process, so otherwise shared between tests.
        get_scores.cache.clear()

    @classmethod
    def setUpTestData(cls) -> None:
        pcap = Pcap.objects.create(title="PCAP", pcap="pcap/test.pcap")
        cls.scenario = Scenario.objects.create(
            title="Scenario", pcap=pcap, description="Detect it."
        )
        Test.objects.create(
            title="Test", pcap=pcap, scenario=cls.scenario, expected=True, hidden=False
        )
        cls.participant = User.objects.create_user("participant")
        cls.participant.groups.add(Group.objects.create(name="Leaderboard - SOC"))
        cls.staff = User.objects.create_user("staff", is_staff=True)

    def register(self, **data: str) -> None:
        self.client.post(
            reverse("main:register"),
            {
                "username": "newcomer",
                "email": "newcomer@example.com",
                "password1": "a-long-test-password",
                "password2": "a-long-test-password",
                **data,
            },
        )

    def test_public_pages(self) -> None:
        for name in ("main:index", "main:login", "main:register"):
            with self.subTest(page=name):
                self.assertEqual(self.client.get(reverse(name)).status_code, 200)

    def test_status_is_not_cached(self) -> None:
        self.client.force_login(self.participant)
        url = reverse("main:status", args=[self.scenario.pk])
        before = self.client.get(url).json()
        Submission.objects.create(
            user=self.participant,
            scenario=self.scenario,
            rule=RULE,
            valid=True,
            check_only=False,
        )
        self.assertNotEqual(self.client.get(url).json(), before)

    def test_participant_pages(self) -> None:
        urls = [
            reverse("main:scenarios"),
            reverse("main:scenario", args=[self.scenario.pk]),
            reverse("main:status", args=[self.scenario.pk]),
            reverse("main:leaderboard"),
        ]
        for url in urls:
            with self.subTest(url=url, logged_in=False):
                self.assertEqual(self.client.get(url).status_code, 302)
        self.client.force_login(self.participant)
        for url in urls:
            with self.subTest(url=url, logged_in=True):
                self.assertEqual(self.client.get(url).status_code, 200)

    @mock.patch("main.views.get_dashboard_dataframes", return_value=None)
    def test_dashboard(self, _get_dashboard_dataframes: mock.MagicMock) -> None:
        self.client.force_login(self.participant)
        self.assertEqual(self.client.get(reverse("main:dashboard")).status_code, 403)
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get(reverse("main:dashboard")).status_code, 200)

    def test_error_pages(self) -> None:
        self.client.force_login(self.participant)
        for url, status_code, message in (
            ("/does-not-exist", 404, "This page does not exist."),
            (reverse("main:scenario", args=[0]), 404, "This scenario does not exist."),
            (reverse("main:handout"), 404, "There is no handout available for you."),
            (reverse("main:dashboard"), 403, "only available to organizers."),
        ):
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertContains(response, message, status_code=status_code)
                self.assertTemplateUsed(response, "main/base.html")

    def test_admin_delete_users(self) -> None:
        submission = Submission.objects.create(
            scenario=self.scenario,
            user=self.participant,
            rule=RULE,
            check_only=False,
            valid=True,
        )
        for i in range(3):
            Result.objects.create(
                submission=submission,
                test=Test.objects.create(
                    title=f"Test {i}",
                    pcap=self.scenario.pcap,
                    scenario=self.scenario,
                    expected=True,
                    hidden=False,
                ),
                status="Success",
                score=2,
                n_alerts=1,
            )
        self.client.force_login(User.objects.create_superuser("superuser"))
        url = reverse("admin:auth_user_changelist")
        data = {
            "action": "delete_selected",
            ACTION_CHECKBOX_NAME: [self.participant.pk],
        }

        with CaptureQueriesContext(connection) as queries:
            response = self.client.post(url, data)
            self.assertContains(response, "Results: 3")
            self.assertContains(response, "Submissions: 1")
            self.assertTrue(User.objects.filter(pk=self.participant.pk).exists())
            self.client.post(url, {**data, "post": "yes"})
        # The contents of results are large, so they must not be loaded.
        self.assertFalse([q for q in queries if '"main_result"."eve"' in q["sql"]])
        self.assertFalse(User.objects.filter(pk=self.participant.pk).exists())
        self.assertEqual(Result.objects.count(), 0)

    def test_admin_delete_pcaps(self) -> None:
        self.client.force_login(User.objects.create_superuser("superuser"))
        with tempfile.TemporaryDirectory() as directory:
            with override_settings(MEDIA_ROOT=directory):
                pcaps = [
                    Pcap.objects.create(
                        title=name, pcap=ContentFile(b"pcap", name=f"{name}.pcap")
                    )
                    for name in ("deleted", "shared", "kept")
                ]
                deleted, shared, kept = (Path(pcap.pcap.path) for pcap in pcaps)
                Pcap.objects.create(title="Same file", pcap=pcaps[1].pcap.name)

                with self.captureOnCommitCallbacks(execute=True):
                    self.client.post(
                        reverse("admin:main_pcap_changelist"),
                        {
                            "action": "delete_selected",
                            ACTION_CHECKBOX_NAME: [pcaps[0].pk, pcaps[1].pk],
                            "post": "yes",
                        },
                    )
                    # The files are kept until the deletion is committed.
                    self.assertTrue(deleted.exists())

                self.assertFalse(
                    Pcap.objects.filter(title__in=["deleted", "shared"]).exists()
                )
                self.assertFalse(deleted.exists())
                self.assertTrue(shared.exists())
                self.assertTrue(kept.exists())

    def assert_handout(self, available: bool) -> None:
        url = reverse("main:handout")
        page = self.client.get(reverse("main:index"))
        self.assertEqual(f'href="{url}"' in page.content.decode(), available)
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200 if available else 404)
        if available:
            self.assertContains(response, b"%PDF-")

    def test_handout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with override_settings(HANDOUT_DIR=Path(directory)):
                self.assertNotContains(
                    self.client.get(reverse("main:index")), reverse("main:handout")
                )
                self.client.force_login(self.participant)

                group_directory = Path(directory) / "group2"
                group_directory.mkdir()
                with self.subTest("no experiment group and no file"):
                    self.assert_handout(False)
                self.participant.groups.add(
                    Group.objects.create(name="Experiment Group - 1"),
                    Group.objects.create(name="Experiment Group - 2"),
                )
                with self.subTest("experiment groups without a file"):
                    self.assert_handout(False)
                (group_directory / "handout.pdf").write_bytes(b"%PDF-")
                with self.subTest("experiment group with a file"):
                    self.assert_handout(True)
                self.participant.groups.remove(
                    Group.objects.get(name="Experiment Group - 2")
                )
                with self.subTest("file of another experiment group"):
                    self.assert_handout(False)

    @override_settings(REGISTRATION_PASSWORD="")
    def test_registration(self) -> None:
        self.register()
        self.assertTrue(User.objects.filter(username="newcomer").exists())

    @override_settings(REGISTRATION_PASSWORD="welcome")
    def test_registration_with_code(self) -> None:
        self.register(code="wrong")
        self.assertFalse(User.objects.filter(username="newcomer").exists())
        self.register(code="welcome")
        self.assertTrue(User.objects.filter(username="newcomer").exists())

    def test_usernames_are_ascii(self) -> None:
        with override_settings(REGISTRATION_PASSWORD=""):
            self.register(username="jos\u00e9")
        self.client.force_login(User.objects.create_superuser("superuser"))
        for username in ("jos\u00e9", "jose"):
            self.client.post(
                reverse("admin:auth_user_add"),
                {
                    "username": username,
                    "usable_password": "true",
                    "password1": "a-long-test-password",
                    "password2": "a-long-test-password",
                },
            )
        self.assertFalse(User.objects.filter(username="jos\u00e9").exists())
        self.assertTrue(User.objects.filter(username="jose").exists())

    def test_scenario_titles_are_ascii(self) -> None:
        self.client.force_login(User.objects.create_superuser("superuser"))
        for title in ("Caf\u00e9", "Cafe (1)"):
            self.client.post(
                reverse("admin:main_scenario_add"),
                {
                    "title": title,
                    "pcap": self.scenario.pcap.pk,
                    "description": "Detect it.",
                    "ordering_priority": 0,
                },
            )
        self.assertFalse(Scenario.objects.filter(title="Caf\u00e9").exists())
        self.assertTrue(Scenario.objects.filter(title="Cafe (1)").exists())

    @mock.patch("main.views.validate_rule", return_value=(False, "Suricata output"))
    def test_submit_rule(self, _validate_rule: mock.MagicMock) -> None:
        self.client.force_login(self.participant)
        for check_only in ("true", "false"):
            response = self.client.post(
                reverse("main:submit", args=[self.scenario.pk]),
                {"rule": RULE, "check_only": check_only},
            )
            self.assertEqual(response.status_code, 200)
        self.assertEqual(Submission.objects.count(), 2)

    def test_scenarios_are_not_cached(self) -> None:
        self.client.force_login(self.staff)
        self.assertNotContains(self.client.get(reverse("main:scenarios")), "Added")
        added = Scenario.objects.create(
            title="Added", pcap=self.scenario.pcap, description=""
        )
        self.assertContains(self.client.get(reverse("main:scenarios")), "Added")
        added.delete()
        self.assertNotContains(self.client.get(reverse("main:scenarios")), "Added")

    def test_first_scenario(self) -> None:
        self.client.force_login(self.participant)
        url = reverse("main:scenario_first")
        self.assertRedirects(
            self.client.get(url), reverse("main:scenario", args=[self.scenario.pk])
        )
        Scenario.objects.all().delete()
        self.assertRedirects(self.client.get(url), reverse("main:scenarios"))


class ResultTests(TestCase):
    """Tests for the pages that process the results of submissions."""

    @classmethod
    def setUpTestData(cls) -> None:
        cls.pcap = Pcap.objects.create(title="PCAP", pcap="pcap/test.pcap")
        cls.scenario = Scenario.objects.create(
            title="Scenario", pcap=cls.pcap, description=""
        )
        cls.malicious, cls.benign, cls.hidden = (
            Test.objects.create(
                title=title,
                pcap=cls.pcap,
                scenario=cls.scenario,
                expected=expected,
                hidden=hidden,
            )
            for title, expected, hidden in (
                ("Malicious", True, False),
                ("Benign", False, False),
                ("Hidden", True, True),
            )
        )
        cls.user = User.objects.create_user("participant")
        cls.user.groups.add(Group.objects.create(name="Leaderboard - SOC"))
        cls.staff = User.objects.create_user("staff", is_staff=True)

    def setUp(self) -> None:
        get_scores.cache.clear()

    def submit(self, user: User, **fields: Any) -> Submission:
        return Submission.objects.create(
            **{
                "scenario": self.scenario,
                "user": user,
                "rule": RULE,
                "check_only": False,
                "valid": True,
                "tested": True,
                **fields,
            }
        )

    def add_result(
        self, submission: Submission, test: Test, status: str, score: int, eve: str = ""
    ) -> None:
        Result.objects.create(
            submission=submission,
            test=test,
            status=status,
            score=score,
            eve=eve,
            n_alerts=0,
        )

    def test_scores(self) -> None:
        first = self.submit(self.user)
        self.add_result(first, self.malicious, Result.SUCCESS, 2)
        self.add_result(first, self.benign, Result.SUCCESS, 0)
        self.add_result(first, self.hidden, Result.FAILURE, 0)
        second = self.submit(self.user)
        self.add_result(second, self.malicious, Result.WARNING, 1)
        self.add_result(second, self.benign, Result.SUCCESS, 0)
        self.add_result(second, self.hidden, Result.SUCCESS, 2)
        # Not fully tested, so this has no score yet.
        incomplete = self.submit(self.user)
        self.add_result(incomplete, self.malicious, Result.SUCCESS, 2)

        self.assertEqual(
            get_scores(),
            {self.user.pk: (2, first.submitted_at, 3, second.submitted_at)},
        )
        self.assertEqual((first.score, second.hidden_score), (2, 3))
        self.assertIsNone(incomplete.score)

    def test_leaderboard_without_score(self) -> None:
        for user, n_dashes in ((self.user, 1), (self.staff, 4)):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                response = self.client.get(reverse("main:leaderboard"))
                self.assertContains(response, "<td>-</td>", count=n_dashes, html=True)
                self.assertNotContains(response, "2000")

    def test_leaderboard_queries(self) -> None:
        self.client.force_login(self.staff)

        def count_queries() -> int:
            get_scores.cache.clear()
            with CaptureQueriesContext(connection) as queries:
                self.client.get(reverse("main:leaderboard"))
            return len(queries)

        before = count_queries()
        for i in range(3):
            submission = self.submit(User.objects.create_user(f"user{i}"))
            for test in (self.malicious, self.benign, self.hidden):
                self.add_result(submission, test, Result.SUCCESS, 2)
        self.assertEqual(count_queries(), before)

    def get_dashboard_pages(self) -> list[str]:
        self.client.force_login(self.staff)
        with mock.patch(
            "main.views.get_dashboard_dataframes", return_value=get_dataframes()
        ):
            pages = []
            for url in (
                reverse("main:dashboard"),
                reverse("main:dashboard_scenario", args=[self.scenario.pk]),
                reverse(
                    "main:dashboard_scenario_user",
                    args=[self.scenario.pk, self.user.pk],
                ),
            ):
                response = self.client.get(url)
                self.assertEqual(response.status_code, 200)
                self.assertContains(response, "data:image/svg+xml;base64,")
                pages.append(response.content.decode())
            return pages

    def test_dashboard_data_is_readable_by_web_workers(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rule.parquet"
            write_parquet_atomically(pandas.DataFrame({"a": [1]}), str(path))
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    def test_dashboard_without_best_submissions(self) -> None:
        self.submit(self.user, tested=False)
        self.get_dashboard_pages()

    def test_dashboard(self) -> None:
        flow = {"start": "now", "src_ip": "1.1.1.1", "dest_ip": "2.2.2.2"}
        alert = {"event_type": "alert", "proto": "ICMP", "flow": flow}
        events = [
            {**alert, "payload": base64.b64encode(b"<decoded>").decode()},
            {**alert, "payload": base64.b64encode(b"\xff").decode()},
            alert,
            alert,
            {"event_type": "stats"},
        ]
        submission = self.submit(self.user)
        # There are no results with the status "Warning".
        true_positive = {**alert, "payload": base64.b64encode(b"malicious").decode()}
        self.add_result(
            submission, self.malicious, Result.SUCCESS, 2, json.dumps(true_positive)
        )
        self.add_result(submission, self.hidden, Result.ERROR, 0)
        self.add_result(
            submission,
            self.benign,
            Result.SUCCESS,
            0,
            "\n".join(map(json.dumps, events)) + "\nnot JSON",
        )

        _, page, participant_page = self.get_dashboard_pages()
        # Alerts on malicious tests are not false positives.
        self.assertNotIn('<p class="card-text">malicious</p>', page)
        self.assertIn("Logged in as <i>staff</i>", participant_page)
        self.assertIn("in the Scenario scenario", participant_page)
        self.assertIn("&lt;decoded&gt;", page)
        self.assertIn("Raw payload: /w==", page)
        self.assertEqual(page.count("No payload"), 1)
        self.assertIn("<b>2 FPs</b>", page)
        # Each accordion item can be expanded separately.
        for i in range(1, 7):
            self.assertEqual(page.count(f'id="collapse-principle-{i}"'), 1)

    def test_error_does_not_affect_performance(self) -> None:
        submission = self.submit(self.user)
        self.add_result(submission, self.malicious, Result.SUCCESS, 2)
        self.add_result(submission, self.benign, Result.ERROR, 0)
        self.add_result(submission, self.hidden, Result.ERROR, 0)
        _, rule_df, _, _ = get_dataframes()
        self.assertEqual(rule_df.loc[submission.pk, "Recall"], 1)
        self.assertTrue(rule_df["Precision"].isna().all())


class WorkerTests(TestCase):
    """Tests for running a test, with a fake Suricata that writes the given files."""

    @classmethod
    def setUpTestData(cls) -> None:
        pcap = Pcap.objects.create(title="PCAP", pcap="pcap/test.pcap")
        cls.scenario = Scenario.objects.create(
            title="Scenario", pcap=pcap, description=""
        )
        cls.benign = Test.objects.create(
            title="Benign",
            pcap=pcap,
            scenario=cls.scenario,
            expected=False,
            hidden=False,
        )
        cls.submission = Submission.objects.create(
            scenario=cls.scenario,
            user=User.objects.create_user("participant"),
            rule=RULE,
            check_only=False,
            valid=True,
        )

    def run_test(
        self, files: dict[str, str], returncode: int = 0, timeout: bool = False
    ) -> Result:
        directories = []

        def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
            directory = command[command.index("-l") + 1]
            directories.append(os.path.dirname(directory))
            for name, content in files.items():
                (Path(directory) / name).write_text(content)
            if timeout:
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])
            return subprocess.CompletedProcess(command, returncode, "", "")

        # Cache the version before Suricata is replaced.
        version = get_suricata_version()
        with (
            mock.patch("main.service.subprocess.run", side_effect=run),
            # The tests run in a transaction, which closing the connection would abort.
            mock.patch("main.service.close_old_connections"),
        ):
            TestService.test_submission(self.submission, self.benign)

        self.assertFalse(os.path.exists(directories[0]))
        result = Result.objects.get()
        self.assertEqual(result.suricata_version, version)
        return result

    def test_suricata_version(self) -> None:
        self.assertRegex(get_suricata_version(), r"^\d+\.\d+\.\d+")

    def test_suricata_docs_url(self) -> None:
        for version, release in (
            ("8.0.8", "suricata-8.0.8"),
            ("9.0.0-dev", "latest"),
            ("", "latest"),
        ):
            with (
                self.subTest(version=version),
                mock.patch("main.utils.get_suricata_version", return_value=version),
            ):
                url = f"https://docs.suricata.io/en/{release}/rules/"
                self.assertEqual(get_suricata_docs_url(), url)

        response = self.client.get(reverse("main:login"))
        self.assertContains(response, f'href="{get_suricata_docs_url()}"')

    def test_grade(self) -> None:
        self.assertEqual(
            [grade(True, n) for n in range(3)],
            [(Result.FAILURE, 0), (Result.SUCCESS, 2), (Result.WARNING, 1)],
        )
        self.assertEqual(
            [grade(False, n) for n in range(2)],
            [(Result.SUCCESS, 0), (Result.FAILURE, -1)],
        )

    def test_graded(self) -> None:
        files = {"suricata.log": "log", "fast.log": "", "eve.json": ""}
        self.assertEqual(self.run_test(files).status, Result.SUCCESS)

        # Testing a submission again replaces the result.
        files["eve.json"] = '{"event_type": "alert"}\n'
        result = self.run_test(files)
        self.assertEqual((result.status, result.score), (Result.FAILURE, -1))

    def test_not_graded(self) -> None:
        files = {"suricata.log": "log", "fast.log": "", "eve.json": '{"event'}
        for name, result in (
            ("timeout", self.run_test(files, timeout=True)),
            ("timeout without files", self.run_test({}, timeout=True)),
            ("crash", self.run_test(files, returncode=-11)),
            ("no alerts file", self.run_test({"suricata.log": "log"})),
        ):
            with self.subTest(name):
                self.assertEqual((result.status, result.score), (Result.ERROR, 0))
                self.assertTrue(result.log.startswith("Suricata "))
