import os
from pathlib import Path
from urllib.parse import quote

import psycopg2
from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env", override=False)


def database_url() -> str:
    configured_url = os.getenv("DATABASE_URL")
    if configured_url:
        return configured_url

    password = os.getenv("data_base_password")
    if not password:
        raise RuntimeError("data_base_password is not configured in .env.")

    host = os.getenv("DB_HOST", "db.rtaflfbovncewtzfdefh.supabase.co")
    port = os.getenv("DB_PORT", "5432")
    database = os.getenv("DB_NAME", "postgres")
    user = os.getenv("DB_USER", "postgres")
    encoded_password = quote(password, safe="")
    return (
        f"postgresql://{quote(user, safe='')}:{encoded_password}"
        f"@{host}:{port}/{quote(database, safe='')}?sslmode=require"
    )


def connect_database() -> psycopg2.extensions.connection:
    primary_url = database_url()
    try:
        return psycopg2.connect(primary_url, connect_timeout=5)
    except psycopg2.OperationalError:
        fallback_url = os.getenv("LOCAL_DATABASE_URL")
        if not fallback_url:
            raise
        return psycopg2.connect(fallback_url, connect_timeout=5)
