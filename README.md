# AI Incident Response Agent

A small FastAPI application for investigating CI/CD deployment failures. It stores local incident records in SQLite, recalls related experience from Hindsight Cloud, and asks Groq to analyze sanitized logs. Recommendations are advisory; the app does not connect to deployment systems.

## Requirements

- Python 3.13 (verified locally with FastAPI, Groq, and `hindsight-client`)
- A Groq API key
- A Hindsight Cloud account, memory bank, and API key

Python 3.15.3 is installed on the original environment, but this MVP uses Python 3.13 because Groq's published classifiers currently include 3.13 and stop at 3.14. The existing `.venv` was left intact; `.venv313` is the verified app environment.

## Configure

Copy `.env.example` to `.env` and enter keys from your Groq and Hindsight Cloud accounts. Keep `.env` private; it is ignored by Git. Create the Hindsight bank once in the Cloud console, then set its bank ID in `HINDSIGHT_BANK_ID`. The default bank ID is `incident-response`.

```sh
cp .env.example .env
# Edit .env and set GROQ_API_KEY and HINDSIGHT_API_KEY.
```

The backend reads `.env` at startup. Hindsight Cloud uses `https://api.hindsight.ai` by default. No API key is sent to the browser. Analysis requires both services: it fails clearly when credentials are absent and does not substitute mock memories or model output.

## Install and run

```sh
python3.13 -m venv .venv313
source .venv313/bin/activate
python -m pip install -r backend/requirements.txt
uvicorn backend.main:app --reload
```

Open <http://127.0.0.1:8000>. SQLite creates `data/incidents.sqlite3` on first start. Health and configuration status are available at `/api/health` and `/api/config`.

## Workflow

1. Submit a CI/CD log and optional service/build context.
2. The backend redacts common token, key, password, bearer, JWT, and private-key patterns, stores the sanitized log, recalls Hindsight memories, then sends the sanitized log and recalled context to Groq.
3. Review likely causes and exact log evidence. Citations are checked against the cited line after redaction; mismatched evidence is omitted.
4. Record attempts. Failed attempts are retained in Hindsight as failures, never as fixes.
5. Mark an incident resolved only after entering a user-confirmed resolution. That resolution is retained in Hindsight. Unresolved outcomes stay local and are not represented as successful fixes.
6. Open **Patterns** and choose **Run reflect** to request an on-demand Hindsight reflection. It is never called automatically for each incident.

The sample at `sample_logs/synthetic-dependency-failure.log` is synthetic test input, not a stored incident or a Hindsight memory.

## API

- `GET /api/health` — app and configured-service status
- `GET /api/incidents` — locally stored incident list
- `POST /api/incidents/analyze` — recall, analyze, and store a sanitized log
- `GET /api/incidents/{id}` — incident details and attempts
- `POST /api/incidents/{id}/attempts` — record troubleshooting
- `PATCH /api/incidents/{id}/outcome` — record unresolved or user-confirmed resolved outcome
- `POST /api/patterns/reflect` — run Hindsight reflect when requested

## Data and safety notes

- SQLite holds sanitized logs, model analysis, attempts, and outcomes locally. Hindsight Cloud receives retained incident summaries and confirmed learning.
- Logs are untrusted input. Redaction uses patterns and cannot guarantee detection of every secret format; review logs before submitting.
- Hindsight Cloud and Groq calls may incur account usage or credits. Keep credentials in backend environment variables.
- This hackathon MVP has no user authentication, multi-tenant isolation, automated CI log ingestion, or production control integrations.
