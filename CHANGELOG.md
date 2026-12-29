# Changelog

## 2026-12-29

- Dependencies brought up to date: FastAPI 0.170, Starlette 1.11, SQLAlchemy 2.1, pandas 3.1, scikit-learn 1.10, NumPy 2.6 (now pinned, since the Isolation Forest results depend on it). The evaluation was rerun with them and every committed result matched exactly.
- Postgres driver moved from psycopg2 to psycopg 3, which SQLAlchemy 2.1 uses for `postgresql://` URLs. The new Compose job in CI caught the API crashing at startup without it. Checked against a real Postgres 16: the evaluation gives the same results and the API stores events.
- Python 3.12 or newer. The old pins had no wheels for Python 3.13, so `pip install` failed there; scikit-learn 1.10 and NumPy 2.6 need 3.12.
- Docker image on Python 3.13.
- Timestamps use `datetime.now(UTC)` instead of the deprecated `utcnow()`, stored as naive UTC as before.
- Tests use `httpx2`, which Starlette's test client now expects.
- CI tests on Python 3.12 and 3.13 and starts the real Compose stack (API + Postgres), then checks the API key is enforced, an event is stored and the dashboard is served with its security headers.
- pip-audit checks the runtime dependencies with no exceptions. The one exception in the development set is explained in `.github/workflows/ci.yml`.

## 2026-10

- API hardening, the full data trail behind the evaluation, honest metrics and a slimmer image.
