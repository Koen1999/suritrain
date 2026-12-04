import copy
import json
import logging
import math
import os
import random
import re
import subprocess
import tempfile
import time
import urllib.request
from functools import lru_cache

import deepmerge
import psutil
import yaml
from django.conf import settings
from django.db import close_old_connections, transaction
from django.utils import timezone

from .models import Pcap, Result, Submission, Test
from .utils import SURICATA_PATH, format_rule

PCAP_HOST_URL = settings.PCAP_HOST_URL
N_WORKERS = int(os.environ.get("N_WORKERS", math.floor((os.cpu_count() or 1) * 0.85)))
WORKER_NICENESS = 5
# Seconds between checks whether the workers are still running.
WORKER_CHECK_INTERVAL = 10

BACKOFF_FACTOR = 1.5
MAX_SLEEPTIME = 60

STORE_YAML = True
STORE_LOG = True
STORE_EVE = True
STORE_FAST = True
MAX_ALERTS = 100
SURICATA_TIMEOUT = 30

_SURICATA_YAML = """\
vars:
  address-groups:
    HOME_NET: "any"
    EXTERNAL_NET: "any"
    AIM_SERVERS: $EXTERNAL_NET
    DC_SERVERS: $HOME_NET
    DNP3_CLIENT: $HOME_NET
    DNP3_SERVER: $HOME_NET
    DNS_SERVERS: $HOME_NET
    ENIP_CLIENT: $HOME_NET
    ENIP_SERVER: $HOME_NET
    HTTP_SERVERS: $HOME_NET
    MODBUS_CLIENT: $HOME_NET
    MODBUS_SERVER: $HOME_NET
    SMTP_SERVERS: $HOME_NET
    SQL_SERVERS: $HOME_NET
    TELNET_SERVERS: $HOME_NET
stats:
  enabled: no
detect:
  # Caching does not speed up loading a few rules, and the cache would grow with every new rule.
  sgh-mpm-caching: no
outputs:
  - fast:
      enabled: yes
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      metadata: true
      types:
        - alert:
            payload: yes
            payload-buffer-size: 1 KB
            payload-printable: yes
            payload-length: yes
            # packet: yes
            metadata:
              app-layer: true
              flow: true
              rule:
                metadata: true
                raw: true
                reference: true
            http-body: yes
            http-body-printable: yes
            # websocket-payload: yes
            # websocket-payload-printable: yes
            tagged-packets: yes
            verdict: yes
        # - anomaly:
        #     enabled: yes
        #     types:
        #       decode: yes
        #       stream: yes
        #       applayer: yes
        #     packethdr: yes
        # - http:
        #     extended: yes
        #     dump-all-headers: both
        # - dns:
        #     version: 2
        #     enabled: yes
        #     requests: yes
        #     responses: yes
        #     formats: [detailed, grouped]
        #     types: [a, aaaa, cname, mx, ns, ptr, txt]
        # - http2
        # - tls:
        #     extended: yes
        #     session-resumption: yes
        #     ja4: on
        #     custom: [subject, issuer, session_resumed, serial, fingerprint, sni, version, not_before, not_after, certificate, chain, ja3, ja3s, ja4]
vlan:
  use-for-tracking: false
defrag:
  memcap: 32mb
  memcap-policy: ignore
  hash-size: 65536
  trackers: 65535
  max-frags: 65535
  prealloc: yes
  timeout: 3600
reassembly:
  memcap: 512 MB
  depth: 64 MB
  check-overlap-different-data: true
flow-timeouts:
  default:
    new: 3600
    established: 3600
    closed: 0
    bypassed: 3600
    emergency-new: 3600
    emergency-established: 3600
    emergency-closed: 0
    emergency-bypassed: 3600
  icmp:
    new: 3600
    established: 3600
    bypassed: 3600
    emergency-new: 3600
    emergency-established: 3600
    emergency-bypassed: 3600
  tcp:
    new: 3600
    established: 3600
    closed: 0
    bypassed: 3600
    emergency-new: 3600
    emergency-established: 3600
    emergency-closed: 0
    emergency-bypassed: 3600
  udp:
    new: 3600
    established: 3600
    bypassed: 3600
    emergency-new: 3600
    emergency-established: 3600
    emergency-bypassed: 3600
stream:
  midstream: true
  async_oneside: true
  inline: yes
  drop-invalid: false
  checksum-validation: yes
app-layer:
  protocols:
    http:
      enabled: yes
      byterange:
        memcap: 1000mb
        timeout: 3600
      default-config:
        personality: IDS
      libhtp:
        default-config:
           personality: IDS
           request-body-limit: 64mb
           response-body-limit: 64mb
           request-body-minimal-inspect-size: 64mb
           request-body-inspect-window: 64mb
           response-body-minimal-inspect-size: 64mb
           response-body-inspect-window: 64mb
           response-body-decompress-layer-limit: 8
           http-body-inline: auto
           swf-decompression:
             enabled: yes
             type: both
             compress-depth: 64mb
             decompress-depth: 64mb
           randomize-inspection-sizes: no
           double-decode-path: yes
           double-decode-query: yes
           lzma-enabled: true
           lzma-memlimit: 64mb
           compression-bomb-limit: 64mb
           decompression-time-limit: 100000
           max-tx: 51200
    dns:
      enabled: yes
    http2:
      enabled: yes
      max-streams: 4096
      max-table-size: 65536
      max-reassembly-size: 102400
    tls:
      enabled: yes
      detection-ports:
        dp: 443
      ja3-fingerprints: auto
      ja4-fingerprints: auto
      encryption-handling: full
pcap-file:
  checksum-checks: no
"""  # noqa: E501

_merger = deepmerge.Merger(
    [
        (list, ["override"]),
        (dict, ["merge"]),
    ],
    ["override"],
    ["override"],
)

with open("/etc/suricata/suricata.yaml", "r") as suricata_yaml_file:
    default_suricata_yaml: dict = yaml.safe_load(suricata_yaml_file)
suricata_yaml = _merger.merge(default_suricata_yaml, yaml.safe_load(_SURICATA_YAML))

logger = logging.getLogger(__name__)


@lru_cache(maxsize=1)
def get_suricata_version() -> str:
    """Return the version of the installed Suricata, e.g. "8.0.8", or an empty string if unknown."""
    try:
        output = subprocess.run(  # noqa: S603
            [SURICATA_PATH, "-V"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        logger.exception("Failed to determine the Suricata version")
        return ""

    match = re.search(r"Suricata version (.+?)(?: RELEASE)?\s*$", output, re.MULTILINE)
    return match[1] if match is not None else ""


def read_log(path: str) -> str | None:
    """Return the contents of a file written by Suricata, or None if it was not written."""
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def count_eve_alerts(eve: str) -> int:
    return sum(json.loads(line)["event_type"] == "alert" for line in eve.splitlines())


def grade(expected: bool, n_alerts: int) -> tuple[str, int]:
    """Return the status and score of a test, given whether it should raise an alert."""
    if not expected:
        return (Result.FAILURE, -1) if n_alerts > 0 else (Result.SUCCESS, 0)
    if n_alerts == 0:
        return Result.FAILURE, 0
    if n_alerts > 1:
        return Result.WARNING, 1
    return Result.SUCCESS, 2


class TestService:
    @staticmethod
    def _set_low_priority() -> None:
        os.nice(WORKER_NICENESS)

    @staticmethod
    def start() -> None:
        # Preload pcaps for tests
        for pcap in Pcap.objects.all():
            TestService.ensure_pcap_availability(pcap)

        logger.info("PCAPs have been preloaded for testing.")

        workers = [TestService._start_worker() for _ in range(N_WORKERS)]

        while True:
            time.sleep(WORKER_CHECK_INTERVAL)

            for i, worker in enumerate(workers):
                if worker.poll() is not None:
                    logger.error(
                        "Test worker exited with code %s and is restarted",
                        worker.returncode,
                    )
                    workers[i] = TestService._start_worker()

    @staticmethod
    def _start_worker() -> subprocess.Popen:
        return subprocess.Popen(
            ["/venv/bin/python3", "manage.py", "starttestserviceworker"],
            preexec_fn=TestService._set_low_priority,  # noqa: PLW1509
        )

    @staticmethod
    def stop() -> None:
        # The service comes first, because it restarts workers that exit.
        for command in ("starttestservice", "starttestserviceworker"):
            for proc in psutil.process_iter():
                try:
                    if proc.cmdline() == ["/venv/bin/python3", "manage.py", command]:
                        proc.kill()
                        logger.info("Killed existing process %s.", command)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

    @staticmethod
    def ensure_pcap_availability(pcap: Pcap) -> None:
        if os.path.exists(pcap.pcap.path):
            return

        if not os.path.exists(os.path.dirname(pcap.pcap.path)):
            os.makedirs(os.path.dirname(pcap.pcap.path))

        logger.info(
            "Downloading PCAP %s for running tests from %s", pcap.title, pcap.pcap.url
        )

        try:
            urllib.request.urlretrieve(  # noqa: S310
                "/".join([PCAP_HOST_URL, pcap.pcap.url]),  # noqa: FLY002
                pcap.pcap.path,
            )
        except Exception as e:
            raise RuntimeError(
                f"Failed to download PCAP for running tests: {pcap.title}"
            ) from e

    @staticmethod
    def start_loop() -> None:
        sleeptime = random.uniform(0, MAX_SLEEPTIME / 10)  # noqa: S311
        while True:
            origin = "UNKNOWN"

            # Close old connections to prevent OperationalError
            close_old_connections()
            cycle_start_time = time.time()
            # Get all testable submissions
            submissions = (
                Submission.objects.filter(valid=True, check_only=False)
                .order_by("submitted_at")
                .all()
            )

            # Select untested submission and mark as tested atomically
            untested_submissions = (
                submissions.filter(tested=False).order_by("submitted_at").all()
            )

            if len(untested_submissions) == 0:
                # If no submission is found, sleep and backoff
                time.sleep(sleeptime)
                sleeptime = min(MAX_SLEEPTIME, sleeptime * BACKOFF_FACTOR)
                continue

            # If a submission is found decrease backoff time
            sleeptime = sleeptime / BACKOFF_FACTOR

            # Determine the submission with the highest priority
            # - If a submission has been waiting the longest it will be tested
            # - Unless there is a newer submission from the same user/scenario, then that one will be tested
            # - Unless a more recent submission for that user/scenario has already been tested
            i = 0
            submission = untested_submissions[0]

            # Check if the most recent submission for the same user/scenario is not yet tested by another worker
            if submission is None:
                continue

            # Check if the current submission is the most recent untested submission for the user/scenario
            while (
                submissions.filter(
                    user=submission.user,
                    scenario=submission.scenario,
                    submitted_at__gt=submission.submitted_at,
                ).count()
                > 0
            ):
                # If a newer untested submission for the same user/scenario exists and no newer submissions for the same user/scenario have been tested yet, select the most recent one for testing  # noqa: E501
                if (
                    submissions.filter(
                        user=submission.user,
                        scenario=submission.scenario,
                        submitted_at__gt=submission.submitted_at,
                        tested=False,
                    ).count()
                    > 0
                ) and (
                    submissions.filter(
                        user=submission.user,
                        scenario=submission.scenario,
                        submitted_at__gt=submission.submitted_at,
                        tested=True,
                    ).count()
                    == 0
                ):
                    submission = submissions.filter(
                        user=submission.user,
                        scenario=submission.scenario,
                        submitted_at__gt=submission.submitted_at,
                        tested=False,
                    ).last()

                    origin = "RECENT"

                    break

                i += 1

                # If all users have had their most recent submission for each scenario tested, start clearing the backlog
                if i >= len(untested_submissions):
                    submission = random.choice(untested_submissions)  # noqa: S311
                    origin = "BACKLOG"
                    break

                # Select the next submission
                submission = untested_submissions[i]

            if i == 0:
                origin = "OLDEST"

            with transaction.atomic():
                # Check if the most recent submission for the same user/scenario is not yet tested by another worker
                if submission is None or submission.pk is None:
                    continue

                # Select for update
                submission = Submission.objects.select_for_update().get(
                    pk=submission.pk
                )

                # Check if the most recent submission for the same user/scenario is not yet tested by another worker
                if submission is None or submission.tested is None:
                    continue

                submission.refresh_from_db()
                if submission.tested:
                    continue

                # Mark selected submission as tested and decrease backoff time
                submission.tested = True
                submission.save()

            logger.debug("Submission selection strategy: %s", origin)

            logger.debug(
                "Selecting submission to test took %s seconds",
                time.time() - cycle_start_time,
            )

            logger.info(
                "Testing submission from user %s for scenario %s with id %s",
                submission.user.username,
                submission.scenario.title,
                submission.pk,
            )

            # Conduct tests
            for test in submission.scenario.tests:
                TestService.test_submission(submission, test)

            logger.debug(
                "Selecting submission and running tests to test took %s seconds",
                time.time() - cycle_start_time,
            )

    @staticmethod
    def test_submission(submission: Submission, test: Test) -> None:
        # Close old connections to prevent OperationalError
        close_old_connections()

        if test.pcap.yaml is not None and test.pcap.yaml != "":
            test_suricata_yaml = _merger.merge(
                copy.deepcopy(suricata_yaml), yaml.safe_load(test.pcap.yaml)
            )
        else:
            test_suricata_yaml = suricata_yaml
        result_yaml = yaml.dump(test_suricata_yaml)

        formatted_rule = format_rule(submission.rule)
        if formatted_rule is None:
            formatted_rule = submission.rule

        # Describes why the test cannot be graded, if that is the case.
        error = None

        # The temporary directory (and everything Suricata writes into it) is always removed.
        with tempfile.TemporaryDirectory(prefix="suritrain-test-") as tmp_dir:
            path = os.path.join(tmp_dir, "rule.rules")
            conf_path = os.path.join(tmp_dir, "suricata.yaml")
            log_path = os.path.join(tmp_dir, "out")
            os.mkdir(log_path)

            with open(path, "w") as fh:
                fh.write(formatted_rule)

            with open(conf_path, "w") as fh:
                fh.write("%YAML 1.1\n---\n\n" + result_yaml)

            try:
                # The rule is only passed as a file, and no shell is involved.
                process = subprocess.run(  # noqa: S603
                    [
                        SURICATA_PATH,
                        "-v",
                        "-S",
                        path,
                        "-c",
                        conf_path,
                        "-l",
                        log_path,
                        "-r",
                        test.pcap.pcap.path,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=SURICATA_TIMEOUT,
                    check=False,
                )
                if process.returncode != 0:
                    error = f"Suricata exited with code {process.returncode}."
            except subprocess.TimeoutExpired:
                error = f"Suricata did not finish within {SURICATA_TIMEOUT} seconds."

            log = read_log(os.path.join(log_path, "suricata.log"))
            eve = read_log(os.path.join(log_path, "eve.json"))
            fast = read_log(os.path.join(log_path, "fast.log"))

        if error is None and eve is None:
            error = "Suricata did not write its alerts."

        n_alerts = len(fast.splitlines()) if fast is not None else 0

        if error is None and eve is not None:
            status, score = grade(test.expected, count_eve_alerts(eve))
        else:
            status, score = Result.ERROR, 0
            log = f"{error}\n{log or ''}"
            logger.warning(
                "Failed to grade submission by user %s with submission ID %s and test %s for scenario %s: %s",
                submission.user.username,
                submission.pk,
                test.title,
                submission.scenario.title,
                log,
            )

        if n_alerts > MAX_ALERTS:
            eve = fast = "Too many alerts to store"

        # Saving result may still fail due to too many alerts or timeout?
        try:
            # Close old connections to prevent OperationalError
            close_old_connections()
            # A submission that is tested again keeps a single result for each test.
            Result.objects.update_or_create(
                submission=submission,
                test=test,
                defaults={
                    "status": status,
                    "score": score,
                    "generated_at": timezone.now(),
                    "suricata_version": get_suricata_version(),
                    "yaml": result_yaml if STORE_YAML else "",
                    "log": (log or "") if STORE_LOG else "",
                    "eve": (eve or "") if STORE_EVE else "",
                    "fast": (fast or "") if STORE_FAST else "",
                    "n_alerts": n_alerts,
                },
            )
        except Exception:
            logger.exception(
                "Failed to save result for submission by user %s with submission ID %s and test %s for scenario %s",
                submission.user.username,
                submission.pk,
                test.title,
                submission.scenario.title,
            )
