import hashlib
import hmac
import logging
import os
import re
import secrets
import smtplib
import ssl
from contextlib import asynccontextmanager
from datetime import datetime
from email.message import EmailMessage
from pathlib import Path

import uvicorn
import psycopg2
from psycopg2 import errors
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.concurrency import run_in_threadpool
from dotenv import load_dotenv

from .config import connect_database


PROJECT_ROOT = Path(__file__).resolve().parent.parent
INDEX_FILE = PROJECT_ROOT / "templates" / "index.html"
SANTA_FILE = PROJECT_ROOT / "templates" / "santa.html"
GAME_FILE = PROJECT_ROOT / "templates" / "game.html"
load_dotenv(PROJECT_ROOT / ".env", override=False)
PASS_KEY_MIN = 10_000
PASS_KEY_MAX = 32_767
RECOVERY_CODE_LENGTH = 8
RECOVERY_CODE_TTL_MINUTES = 10
RECOVERY_MAX_ATTEMPTS = 5
RECOVERY_MAX_REQUESTS_PER_HOUR = 5
RECOVERY_MIN_REQUEST_INTERVAL_SECONDS = 60
RECOVERY_SCRYPT_N = 2**14
EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
logger = logging.getLogger(__name__)

from .game import initialize_game_database, router as game_router

class SignUp(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=80)
    email: str = Field(min_length=3, max_length=254)


class PasskeyRecoveryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=254)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not EMAIL_PATTERN.fullmatch(normalized):
            raise ValueError("Enter a valid email address.")
        return normalized


class PasskeyRecoveryVerify(PasskeyRecoveryRequest):
    code: str = Field(pattern=r"^\d{8}$")


class RecoveryRateLimit(Exception):
    pass


def initialize_database() -> None:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS public.participants_info (
                    name VARCHAR,
                    email VARCHAR PRIMARY KEY,
                    pass_key SMALLINT
                )
                """
            )
            cursor.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS participants_info_pass_key_key
                ON public.participants_info (pass_key)
                WHERE pass_key IS NOT NULL
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS public.passkey_recovery_codes (
                    id BIGSERIAL PRIMARY KEY,
                    email TEXT NOT NULL,
                    code_hash BYTEA,
                    code_salt BYTEA,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    expires_at TIMESTAMPTZ NOT NULL,
                    attempts SMALLINT NOT NULL DEFAULT 0,
                    consumed_at TIMESTAMPTZ
                )
                """
            )
            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS passkey_recovery_codes_email_created_idx
                ON public.passkey_recovery_codes (email, created_at DESC)
                """
            )
            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS passkey_recovery_codes_created_idx
                ON public.passkey_recovery_codes (created_at)
                """
            )


def create_participant(name: str, email: str) -> int:
    from secrets import randbelow

    while True:
        pass_key = randbelow(PASS_KEY_MAX - PASS_KEY_MIN + 1) + PASS_KEY_MIN
        try:
            with connect_database() as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        """
                        INSERT INTO public.participants_info (name, email, pass_key)
                        VALUES (%s, %s, %s)
                        ON CONFLICT (email) DO NOTHING
                        RETURNING pass_key
                        """,
                        (name, email, pass_key),
                    )
                    row = cursor.fetchone()
        except errors.UniqueViolation:
            continue

        if row is None:
            raise ValueError("This email is already registered.")
        return row[0]


def _hash_recovery_code(code: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        code.encode("ascii"),
        salt=salt,
        n=RECOVERY_SCRYPT_N,
        r=8,
        p=1,
        dklen=32,
    )


def create_recovery_challenge(email: str) -> tuple[int | None, str | None]:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                (email,),
            )
            cursor.execute(
                """
                DELETE FROM public.passkey_recovery_codes
                WHERE created_at < NOW() - INTERVAL '1 day'
                """
            )
            cursor.execute(
                """
                SELECT COUNT(*),
                       COALESCE(
                           BOOL_OR(created_at > NOW() - (%s * INTERVAL '1 second')),
                           FALSE
                       )
                FROM public.passkey_recovery_codes
                WHERE email = %s AND created_at > NOW() - INTERVAL '1 hour'
                """,
                (RECOVERY_MIN_REQUEST_INTERVAL_SECONDS, email),
            )
            request_stats: tuple[int, bool] | None = cursor.fetchone()
            if request_stats is None:
                raise RuntimeError("Could not check passkey recovery request limits.")
            recent_count, recently_requested = request_stats
            if recent_count >= RECOVERY_MAX_REQUESTS_PER_HOUR or recently_requested:
                raise RecoveryRateLimit

            cursor.execute(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM public.participants_info
                    WHERE LOWER(email) = %s AND pass_key IS NOT NULL
                )
                """,
                (email,),
            )
            participant_exists: tuple[bool] | None = cursor.fetchone()
            if participant_exists is None:
                raise RuntimeError("Could not check participant record.")
            has_passkey = participant_exists[0]
            code = None
            code_hash = None
            salt = None
            if has_passkey:
                code = f"{secrets.randbelow(10**RECOVERY_CODE_LENGTH):0{RECOVERY_CODE_LENGTH}d}"
                salt = secrets.token_bytes(16)
                code_hash = _hash_recovery_code(code, salt)
            cursor.execute(
                """
                INSERT INTO public.passkey_recovery_codes
                    (email, code_hash, code_salt, expires_at)
                VALUES (%s, %s, %s, NOW() + (%s * INTERVAL '1 minute'))
                RETURNING id
                """,
                (
                    email,
                    psycopg2.Binary(code_hash) if code_hash is not None else None,
                    psycopg2.Binary(salt) if salt is not None else None,
                    RECOVERY_CODE_TTL_MINUTES,
                ),
            )
            inserted_challenge: tuple[int] | None = cursor.fetchone()
            if inserted_challenge is None:
                raise RuntimeError("Could not create a passkey recovery challenge.")
            challenge_id = inserted_challenge[0]
    return challenge_id, code


def email_configuration() -> tuple[str, int, str, str | None, str | None, bool]:
    host = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
    username = os.getenv("SMTP_USERNAME") or None
    sender = (os.getenv("SMTP_FROM") or username or "").strip()
    password = os.getenv("SMTP_PASSWORD") or os.getenv("my_app_password") or None
    if not username or not sender or not password:
        raise RuntimeError("Email delivery is not configured.")
    if bool(username) != bool(password):
        raise RuntimeError("SMTP_USERNAME and SMTP_PASSWORD must be configured together.")
    port = int(os.getenv("SMTP_PORT", "587"))
    use_ssl = os.getenv("SMTP_USE_SSL", "").lower() in {"1", "true", "yes"}
    return host, port, sender, username, password, use_ssl


def send_recovery_code(email: str, code: str) -> None:
    host, port, sender, username, password, use_ssl = email_configuration()
    message = EmailMessage()
    message["Subject"] = "Your Christmas Game passkey recovery code"
    message["From"] = sender
    message["To"] = email
    message.set_content(
        f"Your Christmas Game passkey recovery code is: {code}\n\n"
        f"This code expires in {RECOVERY_CODE_TTL_MINUTES} minutes and can be used once. "
        "If you did not request it, you can ignore this email."
    )

    context = ssl.create_default_context()
    if use_ssl:
        with smtplib.SMTP_SSL(host, port, timeout=10, context=context) as server:
            if username and password:
                server.login(username, password)
            server.send_message(message)
    else:
        with smtplib.SMTP(host, port, timeout=10) as server:
            server.starttls(context=context)
            if username and password:
                server.login(username, password)
            server.send_message(message)


def invalidate_recovery_challenge(challenge_id: int) -> None:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                UPDATE public.passkey_recovery_codes
                SET consumed_at = NOW()
                WHERE id = %s
                """,
                (challenge_id,),
            )


def verify_recovery_code(email: str, code: str) -> tuple[str, str, int] | None:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, code_hash, code_salt, expires_at, attempts, consumed_at
                FROM public.passkey_recovery_codes
                WHERE email = %s
                ORDER BY created_at DESC
                LIMIT 1
                FOR UPDATE
                """,
                (email,),
            )
            challenge = cursor.fetchone()
            if challenge is None:
                return None

            challenge_id, code_hash, salt, expires_at, attempts, consumed_at = challenge
            cursor.execute("SELECT NOW()")
            current_time: tuple[datetime] | None = cursor.fetchone()
            if current_time is None:
                raise RuntimeError("Could not verify the recovery code expiry.")
            now = current_time[0]
            if (
                code_hash is None
                or salt is None
                or consumed_at is not None
                or expires_at <= now
                or attempts >= RECOVERY_MAX_ATTEMPTS
            ):
                return None

            candidate_hash = _hash_recovery_code(code, bytes(salt))
            if not hmac.compare_digest(candidate_hash, bytes(code_hash)):
                cursor.execute(
                    """
                    UPDATE public.passkey_recovery_codes
                    SET attempts = attempts + 1
                    WHERE id = %s
                    """,
                    (challenge_id,),
                )
                return None

            cursor.execute(
                """
                SELECT name, email, pass_key
                FROM public.participants_info
                WHERE LOWER(email) = %s AND pass_key IS NOT NULL
                """,
                (email,),
            )
            participant = cursor.fetchone()
            cursor.execute(
                """
                UPDATE public.passkey_recovery_codes
                SET consumed_at = NOW()
                WHERE id = %s
                """,
                (challenge_id,),
            )
            if participant is None:
                return None
            name, participant_email, pass_key = participant
            return name, participant_email, int(pass_key)


@asynccontextmanager
async def lifespan(_: FastAPI):
    await run_in_threadpool(initialize_database)
    await run_in_threadpool(initialize_game_database)
    yield


app = FastAPI(title="Christmas Game", lifespan=lifespan)
app.include_router(game_router)


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(
        INDEX_FILE,
        media_type="text/html",
        headers={"Cache-Control": "no-store"},
    )


@app.get("/santa", include_in_schema=False)
async def santa() -> FileResponse:
    return FileResponse(
        SANTA_FILE,
        media_type="text/html",
        headers={"Cache-Control": "no-store"},
    )


@app.get("/game", include_in_schema=False)
async def game_page() -> FileResponse:
    return FileResponse(
        GAME_FILE,
        media_type="text/html",
        headers={"Cache-Control": "no-store"},
    )


@app.post("/signup", status_code=201)
async def signup(signup: SignUp) -> dict[str, str]:
    try:
        await run_in_threadpool(create_participant, signup.name, signup.email)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"name": signup.name, "email": signup.email}


@app.post("/passkey-recovery/request", status_code=202)
async def request_passkey_recovery(
    recovery: PasskeyRecoveryRequest,
) -> dict[str, str]:
    try:
        email_configuration()
    except (RuntimeError, ValueError) as exc:
        logger.error("Passkey recovery email configuration is invalid: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Passkey recovery email is not configured. Please contact the game organizer.",
        ) from exc

    try:
        challenge_id, code = await run_in_threadpool(
            create_recovery_challenge,
            recovery.email,
        )
    except RecoveryRateLimit as exc:
        raise HTTPException(
            status_code=429,
            detail="Please wait before requesting another verification code.",
        ) from exc

    if code is not None and challenge_id is not None:
        try:
            await run_in_threadpool(send_recovery_code, recovery.email, code)
        except (OSError, smtplib.SMTPException, RuntimeError, ValueError) as exc:
            logger.exception("Could not send a passkey recovery email.")
            await run_in_threadpool(invalidate_recovery_challenge, challenge_id)
            raise HTTPException(
                status_code=503,
                detail="We could not send the verification email. Please try again later.",
            ) from exc

    return {"message": "If that email is registered, a verification code has been sent."}


@app.post("/passkey-recovery/verify")
async def verify_passkey_recovery(
    recovery: PasskeyRecoveryVerify,
) -> dict[str, str | int]:
    participant = await run_in_threadpool(
        verify_recovery_code,
        recovery.email,
        recovery.code,
    )
    if participant is None:
        raise HTTPException(
            status_code=400,
            detail="The verification code is incorrect or expired.",
        )
    name, email, pass_key = participant
    return {"name": name, "email": email, "pass_key": pass_key}


if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "8000")),
        reload=os.getenv("DEV_RELOAD", "").lower() in {"1", "true", "yes"},
    )
