# Contributing

## Preparing the development environment

To install packages required for running tests, linting, and type checking, run the following command:

```bash
pip install -r djangosite/requirements.txt -r requirements-lint.txt
```

Note that you may want to setup a [virtual environment (venv)](https://docs.python.org/3/library/venv.html) before installing dependencies to prevent conflicts. The Docker image uses Python 3.14 (Ubuntu 26.04).

Configuration is read from environment variables, which Docker Compose loads from `.env`. Create one by copying `.env.example`, which documents all options. Outside Docker, export at least `DJANGO_SECRET_KEY`, or set `DJANGO_DEBUG=true` to use an insecure development key.

## Running tests

The tests check whether the pages are accessible and whether registering and submitting a rule work. They need the PostgreSQL database configured in `.env`, so the simplest way to run them is inside the Docker Compose stack:

```bash
docker compose exec django /venv/bin/python3 manage.py test main
```

## Database migrations

Migrations are committed to the repository. After changing a model, create a migration and commit it:

```bash
docker compose exec django /venv/bin/python3 manage.py makemigrations main
```

CI fails when a model change has no migration.

## Updating frontend dependencies

The Docker image installs the exact versions in `djangosite/package-lock.json`. To update them, for example to fix vulnerabilities, run the following command in `djangosite` and commit the new lock file. Then rebuild the image with `docker compose up -d --build django`. The container generates the Bootstrap, Bootstrap Icons, jQuery, and Popper files and `theme.css` in `djangosite/static` when it starts, so these are not committed.

```bash
npm update --package-lock-only && npm audit fix --package-lock-only
```

## Linting

To automatically fix some linting issues and check for remaining issues, run the following commands:

```bash
black .
ruff check . --fix
pyright
```

Linter and type checker settings live in `pyproject.toml`.

### Markdownlint

If you made changes to `.md` file and want to lint them locally, you have to install `markdownlint` using `npm`.

```bash
npm install -g markdownlint-cli2
```

Now you can lint markdown files using to automatically detect all issues and fix some:

```bash
markdownlint-cli2 --fix "**/*.md"
```

## Continuous integration

Every pull request and every push to `master` runs `.github/workflows/ci.yml`:

1. **Lint**: Black, Ruff, and Pyright.
2. **Build & Test**: validates both Compose files, builds the Docker image, and runs the Django system checks, the missing-migrations check, and the tests inside the image against PostgreSQL 16.
3. **Markdownlint**: lints all Markdown files.

A pull request is ready to merge when all three jobs pass.
