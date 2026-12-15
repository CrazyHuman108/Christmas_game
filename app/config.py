import os
from pathlib import Path
from urllib.parse import quote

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
