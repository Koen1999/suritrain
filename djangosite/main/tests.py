"""Basic tests that check whether the pages are accessible and the main actions work."""

import tempfile
from pathlib import Path
from unittest import mock

from django.contrib.admin.helpers import ACTION_CHECKBOX_NAME
from django.contrib.auth.models import Group, User
from django.core.files.base import ContentFile
from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from .models import Pcap, Result, Scenario, Submission, Test

RULE = 'alert tcp any any -> any any (msg:"Test"; content:"test"; sid:1; rev:1;)'


class PlatformTests(TestCase):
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

    def test_admin_delete_users(self) -> None:
        submission = Submission.objects.create(
            scenario=self.scenario,
            user=self.participant,
            rule=RULE,
            check_only=False,
            valid=True,
        )
        for _ in range(3):
            Result.objects.create(
                submission=submission,
                test=Test.objects.get(),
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
