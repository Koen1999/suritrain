# Provisioning sample scenarios

We provide the sample scenarios and network traces (PCAPs) used in our studies, so you can start with a platform that is ready to use. To use them, load the database state and add the PCAPs to `djangosite_data`. You can also skip this and configure your own scenarios through the admin page (`https://<your domain>/admin`).

## Loading the sample scenarios

Do this on a newly installed platform (see the [installation instructions](README.md#installation)), because existing scenarios, tests, and users with the same IDs are overwritten. Run the commands from the root of the repository, with the platform running.

1. Download and extract the [provisioning archive](https://suritrain.teuwen.net/provisioning.zip) (1.4 GB), which contains the database state and the PCAPs:

   ```bash
   curl -fLO https://suritrain.teuwen.net/provisioning.zip
   unzip provisioning.zip
   ```

2. Load the database state, which contains the scenarios, tests, and sample users:

   ```bash
   docker compose exec -T django /venv/bin/python3 manage.py loaddata --format=json - < provisioning/provisioning.json
   ```

   This fails if you already created a user with the name of one of the sample users below, such as `admin`.

3. Add the PCAPs to `djangosite_data`, and remove the downloaded files:

   ```bash
   mv provisioning/pcap/* djangosite_data/media/pcap/
   rm -r provisioning provisioning.zip
   ```

The scenarios are now available on the platform.

### Sample users

The database state contains the following users, whose passwords are identical to their usernames:

1. `admin`: a superuser with access to the admin page.
2. `tester`: a normal user, simulating the experience of a typical participant.
3. `leaderboard`: a dummy user that can be used to project a leaderboard in a classroom.
4. `leaderboard_hidden`: another dummy user that also shows the scores on hidden tests on the leaderboard.

> **Warning:** Change the passwords of these users (or delete them) immediately on any instance that is reachable from the internet. For example, run `docker compose exec django /venv/bin/python3 manage.py changepassword admin`.

## Network traces

The provisioning data uses the following publicly available traces. "Visible" traces are shown to participants as tests; "Invisible" traces are hidden tests.

Benign network traces:

1. <https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-14/> (Visible)
2. <https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-33/> (Invisible)
3. <https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-7/> (Invisible)
4. <https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-20/> (Invisible)

Malspam Download scenario:

1. <https://www.malware-traffic-analysis.net/2021/04/12/index.html> (Visible)
2. <https://www.malware-traffic-analysis.net/2021/07/02/index.html> (Invisible)
3. <https://www.malware-traffic-analysis.net/2022/09/21/index.html> (Invisible)
4. <https://www.malware-traffic-analysis.net/2023/12/11/index.html> (Invisible)

RAT scenario:

1. <https://www.malware-traffic-analysis.net/2024/01/09/index.html> (Invisible)
2. <https://www.malware-traffic-analysis.net/2024/03/14/index.html> (Invisible)

Some traces used in our studies are not included:

- A third trace for the RAT scenario is not in the public domain and too large (>1 GB) to share.
- The PCAPs of the Baby and PHP Information Disclosure scenarios contain identifying information. PCAPs are hard to anonymize, since identifying information can be contained in many locations. Typical anonymization, such as randomizing IP addresses and removing packet payloads, is not suitable because detection rules may rely on deep packet inspection.
