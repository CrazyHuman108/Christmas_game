import os
from pathlib import Path

import psycopg2
from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env", override=False)


def database_url() -> str:
    return os.getenv("LOCAL_DATABASE_URL", "postgresql:///participants")


def connect_database() -> psycopg2.extensions.connection:
    return psycopg2.connect(database_url(), connect_timeout=5)
