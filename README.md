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

The app uses the PostgreSQL database on this Ubuntu machine only. `LOCAL_DATABASE_URL` defaults to `postgresql:///participants`, which uses the local PostgreSQL socket and the Ubuntu account running the app. It does not read Supabase credentials or remote `DATABASE_URL` settings. Never commit `.env`.

Ensure PostgreSQL listens only on localhost and keep port `5432` closed to the internet. The database must not be included in the website tunnel.

Passkey recovery email uses SMTP. For Gmail, set `SMTP_USERNAME`, `SMTP_PASSWORD` (a Gmail app password), and `SMTP_FROM`. The default server is `smtp.gmail.com` on port `587` with STARTTLS. Some hosting providers block outbound SMTP; this setup is intended to run on your Ubuntu machine.

## Run

```bash
python -m app.main
```

The application is available at:

- `/` — signup
- `/santa` — verified passkey recovery
- `/game` — Deck the Room

The server creates and extends the PostgreSQL tables automatically at startup. Existing signup records remain the source of truth for five-digit passkeys; the game never generates or edits them.

## Hosting through a web tunnel

The app binds to `127.0.0.1:8000` by default. Start it on the Ubuntu machine:

```bash
python -m app.main
```

Then tunnel only the web port, for example with Cloudflare Tunnel:

```bash
cloudflared tunnel --url http://127.0.0.1:8000
```

Share the HTTPS URL printed by the tunnel. Do not tunnel or forward PostgreSQL port `5432`. Keep `ADMIN_PASSWORD`, `ADMIN_SESSION_SECRET`, and SMTP credentials private in `.env`. Use one Uvicorn worker because the game uses a single-process startup initializer.
