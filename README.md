# Christmas Game

FastAPI application for signup, passkey recovery, and the Deck the Room multiplayer game.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Copy the example environment file and fill in your secrets:

```bash
cp .env.example .env
```

Use the Supabase **Session pooler** URL in `DATABASE_URL`. Never commit `.env`.
For local development, `LOCAL_DATABASE_URL=postgresql:///participants` allows the app to start when the Supabase host is unreachable. Remove that variable in production so failures remain visible.

## Run

```bash
python -m app.main
```

The application is available at:

- `/` — signup
- `/santa` — verified passkey recovery
- `/game` — Deck the Room

The server creates and extends the PostgreSQL tables automatically at startup. Existing signup records remain the source of truth for five-digit passkeys; the game never generates or edits them.

## Production

Run Uvicorn behind a TLS-enabled reverse proxy:

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1
```

Use one worker because the game state is coordinated through PostgreSQL and the application uses a single process for startup initialization. Keep `DATABASE_URL`, `ADMIN_PASSWORD`, `ADMIN_SESSION_SECRET`, and SMTP credentials in the deployment environment rather than source control.
