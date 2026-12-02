# TODO

Issues found by reading the code during a review, but not yet confirmed by running it. Check each one, and fix it or remove it from this list.

## Possible bugs

### Test workers (`djangosite/main/service.py`)

- [ ] When Suricata times out (`SURICATA_TIMEOUT`), the result is still graded. A benign test without `eve.json` alerts may then be marked as passed.
- [ ] If Suricata did not write `suricata.log` (e.g. after a timeout or crash), opening it raises `FileNotFoundError` and the worker process exits.
- [ ] `TestService.start()` only watches the worker processes for the first 60 seconds. Workers that die later are not restarted or reported.
- [ ] Temporary rule, config, and log files in `/tmp` are not removed when an exception occurs (no `try`/`finally`).
- [ ] The `RuntimeError` message is also not formatted (`%s` is passed as a separate argument).

### Views and templates (`djangosite/main/views.py`, templates)

- [ ] Dashboard false positives: when an `eve.json` line has no `payload`, `payload` is unbound (or stale from the previous line), raising `UnboundLocalError`. The bare `except:` clauses hide this. Also non-alert event types would raise `KeyError`.
- [ ] Per-scenario dashboard: `.loc[:, ["Failure", "Warning", "Success"]]` and `.sort_values(["Success", "Warning", "Failure"])` raise `KeyError` when one of these statuses never occurs. The same applies to `.sort_values([False, True])` for the design principle plot.
- [ ] `dashboard_scenario.html` uses the undefined variable `{{error|slugify}}` in the design principle accordion, so all items share one id and only the first can be expanded. Both accordions also use `id="accordion"`.
- [ ] `scenario_first` raises `IndexError` when there are no scenarios.
- [ ] Dashboard views assign to slices of DataFrames (`SettingWithCopyWarning`), which may silently not update the data.
- [ ] `dashboard_scenario` computes the same filtered DataFrame twice.

### Caching (`djangosite/main/utils.py`)

- [ ] `get_user_ordered_scenarios` and `get_previous_and_next_user_scenarios` use a per-process `lru_cache`. Scenarios added or removed in the admin are not visible until the uWSGI worker recycles, and a deleted scenario can make `is_scenario_unlocked` raise `ValueError`.

### Deployment

- [ ] Check that uWSGI builds on Python 3.14 (CI will show this).

## Security hardening

- [ ] `SESSION_COOKIE_SECURE` is not enabled.
- [ ] `django-debug-toolbar` is installed and enabled in production.
- [ ] Rule headers and Suricata output are now escaped, but other client-side HTML building in `scenario.js` could be reviewed as well. Trust anything that has to be defined in the admin UI.
- [ ] The Docker build runs `npm upgrade` and `npm audit fix --force`, which makes builds non-reproducible and may introduce breaking upgrades.

## Performance

- [ ] Dashboard figures are rendered at 600 DPI, which is slow and makes pages large. Consider SVG.
- [ ] Each scenario page polls `/status` every second for as long as it is open. Poll only while results are pending, and poll every 60 seconds otherwise.
- [ ] The leaderboard computes scores per user, scenario, and submission with several queries each (N+1).
- [ ] Add database indexes for the common filters (e.g. `Submission(user, scenario, submitted_at)`, `Submission(tested, valid, check_only)`) and a unique constraint on `Result(submission, test)`.

## Code quality

- [ ] Pyright runs in `basic` mode with several rules downgraded to warnings (see `[tool.pyright]` in `pyproject.toml`). Fix the warnings rule by rule and promote the rules back to errors.
- [ ] Ruff only enforces its classic default rules. Consider adding `B` (bugbear), `DJ` (Django), and `S` (bandit), and remove the `E722` per-file ignores by replacing bare `except:` clauses.

## Research reproducibility

- [ ] The ML-based design principle checker (codes `Q000`-`Q005`) used in our studies requires `scikit-learn==1.5.1` and `xgboost==2.0.3`, which are not available for Python 3.14. Downgrade to Python 3.13 for now.
- [ ] Pin the Suricata version used for grading and record it, since different versions may grade the same rule differently. The Docker image installs the latest release from the `oisf/suricata-stable` PPA (8.0.8 in December 2026).
