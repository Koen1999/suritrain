# SuriTrain

[![CI](https://github.com/Koen1999/suritrain/actions/workflows/ci.yml/badge.svg)](https://github.com/Koen1999/suritrain/actions/workflows/ci.yml)

SuriTrain is a web platform for hands-on training in, and research on, writing [Suricata](https://suricata.io/) network intrusion detection rules. Participants inspect network traffic (PCAPs) of attack scenarios, write rules to detect them, and receive immediate feedback. Instructors follow progress on a live classroom dashboard, and researchers can export detailed datasets of how rules are engineered.

## Features

- **Scenarios** with a description, a PCAP to analyze, and an optional PDF handout.
- **Automatic testing** of every submitted rule against visible and hidden tests. Each test is a PCAP that is either malicious (the rule should alert) or benign (the rule should stay silent).
- **Immediate feedback**: Suricata syntax validation, a formatted view of the rule, Suricata's output, and per-test results including the alerts raised.
- **Rule quality feedback**: every checked or submitted rule is analyzed with [suricata-check](https://github.com/Koen1999/suricata-check). Issues, including those on design principles (codes `P000`-`P005`), are color coded by severity.
- **Leaderboard** per participant pool. Scores on hidden tests can be revealed after a workshop.
- **Experiment support**: self-registration with a code, experiment groups, randomized scenario order, and scenario unlocking.
- **Classroom dashboard** for instructors with common syntax errors, test outcomes, design principle adherence, false positives, and per-participant rule engineering processes.
- **Scalable test workers**: additional machines can run tests against the same database.

### Grading

| Test | Rule raises | Result | Points |
| --- | --- | --- | --- |
| Malicious | exactly one alert | Success | 2 |
| Malicious | more than one alert | Warning | 1 |
| Malicious | no alerts | Failure | 0 |
| Benign | no alerts | Success | 0 |
| Benign | any alert | Failure | -1 |
| Any | unknown, because Suricata timed out or crashed | Error | 0 |

A participant's score for a scenario is the score of their best submission. The leaderboard shows the total over all scenarios.

## Publications

If you use SuriTrain or otherwise draw from this work, please cite the following paper:

**Koen T. W. Teuwen, Emmanuele Zambon, and Luca Allodi. 2026. How It's Made: Uncovering Detection Engineering Processes for Network Intrusion Detection Rules. In Proceedings of the 11th International Workshop on Traffic Measurements for Cybersecurity (WTMC ’26), November 2026, The Hague, Netherlands. ACM, New York, NY, USA, 47–61. <https://doi.org/10.1145/3846375.3849098>**

An earlier version of the platform was presented as [POSTER: SuriCap - A Measurement Platform to Study and Evaluate Intrusion Detection Rule Engineering](https://research.tue.nl/en/publications/poster-suricap-a-measurement-platform-to-study-and-evaluate-intru/).

## Architecture

SuriTrain runs as a set of Docker Compose services:

| Service | Purpose |
| --- | --- |
| `django` | The web application (uWSGI), one or more test workers, and the dashboard data builder. |
| `postgres` | The database. Port 5432 is published so remote test workers can connect. |
| `nginx` | Reverse proxy serving the site, static files, media (PCAPs), and the provisioning archive. |
| `certbot` | Obtains and renews Let's Encrypt certificates. |
| `umami`, `pgadmin` | Optional privacy-friendly analytics and database administration. |

Test workers pick up untested submissions from the database, run Suricata on the PCAP of every test of the scenario, and store the results. The dashboard command periodically rebuilds the dashboard data in the background.

## Installation

Requirements: a Linux host with Docker and Docker Compose, and a domain name pointing to it.

1. Clone the repository without the large files in Git LFS, which are not needed to run the platform:

   ```bash
   GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/Koen1999/suritrain.git
   cd suritrain
   ```

2. Create the configuration file `.env`:

   ```bash
   cp .env.example .env
   chmod 600 .env
   ```

   Set the four required secrets (`DJANGO_SECRET_KEY`, `POSTGRES_PASSWORD`, `PGADMIN_DEFAULT_PASSWORD`, and `UMAMI_APP_SECRET`) to different random values, for example generated with `openssl rand -hex 32`. Then set your domain name and review the other settings. If ports 80, 443, or 5432 are already in use, for example by another reverse proxy on the same host, change the settings under `Network`.

3. If you use a domain other than `suritrain.teuwen.net`, also update it in `djangosite/static/robots.txt` and `djangosite/static/.well-known/security.txt`. All other services, including nginx, use `SURITRAIN_DOMAIN` from `.env`.
4. Start the platform, create the Umami database, give PgAdmin access to its data directory, and initialize the database:

   ```bash
   docker compose up -d --build
   docker compose exec postgres createdb -U postgres umami
   sudo chown -R 5050:5050 pgadmin_data
   docker compose exec django /venv/bin/python3 manage.py migrate
   docker compose exec django /venv/bin/python3 manage.py createsuperuser
   ```

   If you want to load our [sample scenarios](PROVISIONING.md) later, do not name the superuser `admin`, since they come with a user of that name.

5. Request TLS certificates for your domain and its `www.`, `umami.`, and `pgadmin.` subdomains. This stops the platform, so start it again afterwards:

   ```bash
   ./init-letsencrypt.sh
   docker compose up -d
   ```

You can now log in at `https://<your domain>/` with the superuser and add scenarios through the admin page at `https://<your domain>/admin`. To start with our sample scenarios, see [PROVISIONING.md](PROVISIONING.md).

### Additional test workers

When many participants submit rules at the same time, run additional test workers on other machines. A worker needs access to the main instance's database (port 5432) and downloads PCAPs from the website.

1. Clone the repository on the worker machine and copy the `.env` of the main instance to it. Add `DATABASE_HOST=<address of the main instance>`, and optionally `N_WORKERS=<number of test runners>` (6 by default).
2. Start the workers:

   ```bash
   docker compose -f docker-compose_worker.yml up -d --force-recreate --build
   ```

### Memory limits for larger deployments

`docker-compose.yml` limits the memory of each service, so that a single service cannot take down the whole machine. A container that exceeds its limit has processes killed, even if the host has memory left. For a larger deployment, raise `mem_limit` of these services to match your host:

- **`django`** (4 GB): shared by the web server, a test runner, and the dashboard. Raise it when you increase `UWSGI_PROCESSES` in `.env` (about 120 MB per process) or collect many submissions, which the dashboard loads into memory. Set `memswap_limit` to the same value as `mem_limit` to keep swap disabled.
- **`postgres`** (2 GB): raise it when you have many participants or additional test workers.

Run `docker compose up -d` to apply the new limits, and `docker stats` to compare the actual memory usage with them. The additional test workers in `docker-compose_worker.yml` have no memory limit.

## Running a workshop

Participants register themselves. By default, anyone who can reach the website can do so. To only let in people you invited, set a registration code (`REGISTRATION_PASSWORD`) and share it with them. The home page explains what taking part means. To create accounts through the admin page instead, set `REGISTRATION_ALLOWED=false` and add each account to a `Leaderboard - ...` group.

To reveal the scores on hidden tests after the workshop, add the participants to the group `Leaderboard - Hidden` on the admin page. Participants in the group `Leaderboard - Hide` are not shown on the leaderboard.

### Distributing handouts

You can distribute PDF handouts in two ways:

- **Per experiment group**, for example with general instructions. Participants in the group `Experiment Group - N` see a **Handout** button in the navigation bar, which downloads `djangosite/handouts/groupN/handout.pdf`. The default is experiment group 1: everyone who registers themselves is added to `Experiment Group - 1`. To give all of them the same handout, you only need to place it in `group1` on the host:

  ```bash
  mkdir -p djangosite/handouts/group1
  cp <your handout>.pdf djangosite/handouts/group1/handout.pdf
  chmod -R a+rX djangosite/handouts
  ```

  The button appears on the next page load, without a restart. It is hidden for participants without an experiment group and when the file does not exist. Accounts created through the admin page are not in an experiment group until you add them to one.

  To give some participants a different handout, place it in, for example, `group2`, and move them from `Experiment Group - 1` to `Experiment Group - 2` on the admin page. A participant should be in only one experiment group.
- **Per scenario**, for example with background on the attack. On the admin page, open the scenario and upload the file under **Details pdf**. A **Handout** link then appears on the scenario's page for all participants. These files are served from `/media/` without a login, so do not use them for confidential material.

## Operations

| Task | Command |
| --- | --- |
| Update the platform after pulling changes | `docker compose up -d --force-recreate --build --no-deps django nginx` followed by `docker compose exec django /venv/bin/python3 manage.py migrate` |
| Retest all submissions (e.g. after changing tests) | `docker compose exec django /venv/bin/python3 manage.py retest` and restart the `django` service |
| Retest submissions with incomplete results | `docker compose exec django /venv/bin/python3 manage.py verifytestresults` |
| Back up the database | `docker compose exec django /venv/bin/python3 manage.py dumpdata > djangosite/dumps/dumpdata.json`, plus a copy of `djangosite_data/media` |
| Restore a backup | `docker compose exec django /venv/bin/python3 manage.py loaddata dumps/dumpdata.json` |
| Disable the dashboard to save resources | Set `DISABLE_DASHBOARD=true` in `.env` |

Note that `retest` deletes all existing test results.

### Upgrading an instance that generated its own migrations

Earlier versions did not include database migrations and generated them during installation. Before pulling a version that includes `djangosite/main/migrations/0001_initial.py`, remove the locally generated migration files from `djangosite/main/migrations/` (keep `__init__.py`), pull, and mark the initial migration as applied:

```bash
docker compose exec django /venv/bin/python3 manage.py migrate main 0001 --fake
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup, tests, and CI. Known issues and planned improvements are tracked in the [GitHub issues](https://github.com/Koen1999/suritrain/issues).

## License

SuriTrain is licensed under the [EUPL-1.2](LICENSE).
