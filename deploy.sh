#!/bin/sh
# Rebuilds and redeploys the platform with the latest base images, and retests submissions with
# incomplete results. Intended to run regularly, e.g. daily from cron.

cd "$(dirname "$0")" || exit 1

manage() {
  docker compose run --rm --no-deps -T --entrypoint /venv/bin/python3 django manage.py "$@"
}

# The platform keeps running while images are built and downloaded, and when that fails.
docker compose build --pull || exit 1
docker compose pull --ignore-buildable || exit 1

docker compose up -d postgres || exit 1
tries=0
until docker compose exec -T postgres pg_isready -q -h 127.0.0.1 -U postgres -d django; do
  tries=$((tries + 1))
  if [ "$tries" -ge 150 ]; then
    echo 'Error: the database did not become ready.' >&2
    exit 1
  fi
  sleep 2
done

# Stop the test workers first, because a submission that is still being tested also has incomplete results.
docker compose stop django
status=0
manage migrate --noinput || status=1
manage verifytestresults || status=1

# Always start the platform again. The test workers then retest the submissions found above.
docker compose up -d --force-recreate || status=1
exit "$status"
