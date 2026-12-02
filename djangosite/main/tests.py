"""Basic tests that check whether the pages are accessible and the main actions work."""

from unittest import mock

from django.contrib.auth.models import Group, User
from django.test import TestCase, override_settings
from django.urls import reverse

from .models import Pcap, Scenario, Submission, Test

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
                "informed_consent": "false",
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
