import hashlib
import hmac
import os
import random
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Header, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from psycopg2 import errors
from psycopg2.extras import Json

from .config import connect_database
from .challenges import CHALLENGES


ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "2580")
ADMIN_SECRET = os.getenv(
    "ADMIN_SESSION_SECRET",
    os.getenv("SECRET_KEY", secrets.token_urlsafe(32)),
)
GAME_DURATION = timedelta(minutes=35)
COUNTDOWN_DURATION = timedelta(seconds=10)
CHALLENGE_DURATION = timedelta(seconds=60)
STARTING_WALLET = 40
WALLET_CAP = 240
SECTIONS = ("A", "B", "C", "D")
AVATARS = {
    "elf",
    "santa",
    "mrs-claus",
    "reindeer",
    "snowman",
    "penguin",
    "gingerbread",
    "grinch",
    "polar-bear",
    "angel",
    "nutcracker",
    "elf-cat",
}
CATALOG = {
    "C01": ("Candy Cane Pair", "basic", 5, 6, 11),
    "C02": ("Paper Snowflakes", "basic", 8, 10, 18),
    "C03": ("Mini Baubles", "basic", 10, 9, 16),
    "C04": ("Holly Wreath", "basic", 12, 8, 15),
    "C05": ("Mantel Stockings", "basic", 15, 11, 22),
    "C06": ("Door Bow", "basic", 18, 14, 20),
    "C07": ("Tiny Present", "basic", 20, 5, 10),
    "C08": ("Wall Stars", "basic", 20, 16, 26),
    "C09": ("Snow Window Spray", "basic", 20, 7, 13),
    "C10": ("Bells", "basic", 20, 8, 11),
    "C11": ("Penguin Pair", "basic", 20, 11, 17),
    "C12": ("Gingerbread Men", "basic", 20, 11, 19),
    "N01": ("String of Lights", "nice", 22, 40, 35),
    "N02": ("Candle Set", "nice", 25, 12, 26),
    "N03": ("Gift Boxes", "nice", 28, 12, 16),
    "N04": ("Wall Garland", "nice", 32, 50, 30),
    "N05": ("Round Rug", "nice", 35, 30, 34),
    "N06": ("Corner Lamp", "nice", 40, 11, 42),
    "N07": ("Nutcracker Guard", "nice", 45, 9, 24),
    "N08": ("Mantel Mirror", "nice", 48, 13, 24),
    "N09": ("Poinsettia Pot", "nice", 50, 10, 23),
    "N10": ("Toy Train", "nice", 55, 38, 18),
    "P01": ("Tree Topper Star", "premium", 60, 7, 13),
    "P02": ("Golden Baubles", "premium", 65, 10, 18),
    "P03": ("Sleigh & Reindeer", "premium", 75, 24, 22),
    "P04": ("Snow Globe", "premium", 80, 11, 24),
    "P05": ("Grand Chandelier", "premium", 90, 24, 40),
    "P06": ("Magical Fire", "premium", 120, 17, 50),
    "P07": ("Ice Chandelier", "premium", 150, 24, 40),
    "P08": ("Rainbow Tree", "premium", 200, 26, 38),
}
REWARD_BY_DIFFICULTY = {"easy": 5, "medium": 15, "hard": 30}


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=5, max_length=5, pattern=r"^\d{5}$")


class AdminLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=1, max_length=200)


class ProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    display_name: str = Field(min_length=2, max_length=20)
    section: str
    avatar_id: str

    @field_validator("display_name")
    @classmethod
    def normalize_display_name(cls, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 2:
            raise ValueError("Display name must contain at least 2 characters.")
        return normalized

    @field_validator("section")
    @classmethod
    def validate_section(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in SECTIONS:
            raise ValueError("Choose a valid section.")
        return normalized

    @field_validator("avatar_id")
    @classmethod
    def validate_avatar(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in AVATARS:
            raise ValueError("Choose a valid avatar.")
        return normalized


class BuyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_id: str

    @field_validator("item_id")
    @classmethod
    def validate_item(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in CATALOG:
            raise ValueError("Unknown decoration.")
        return normalized


class LayoutItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_instance_id: uuid.UUID
    x: float = Field(ge=-100, le=100)
    y: float = Field(ge=-100, le=100)
    z: int = Field(ge=0, le=10000)


class RemoveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_instance_id: uuid.UUID


class AnswerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    answer: str = Field(min_length=1, max_length=100)


class VoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    room_id: uuid.UUID
    score: int = Field(ge=1, le=10)


class AdminRemoveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    join_number: int = Field(ge=1)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _participant_token(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Sign in to continue.")
    token = authorization[7:].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Sign in to continue.")
    return token


def _admin_token(authorization: str | None) -> str:
    token = _participant_token(authorization)
    try:
        payload, signature = token.rsplit(".", 1)
        expected = hmac.new(
            ADMIN_SECRET.encode("utf-8"),
            payload.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise ValueError
        role, issued_at = payload.split(":", 1)
        if role != "admin" or int(issued_at) < int(datetime.now(timezone.utc).timestamp()) - 86400:
            raise ValueError
    except (TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Admin session expired.") from None
    return token


def _get_participant(cursor: Any, authorization: str | None) -> tuple[Any, ...]:
    token = _participant_token(authorization)
    cursor.execute(
        """
        SELECT participant_id, name, email, pass_key, display_name, section,
               avatar_id, join_number, wallet, created_profile, joined_at, shared
        FROM public.participants_info
        WHERE session_token_hash = %s
        """,
        (_token_hash(token),),
    )
    participant = cursor.fetchone()
    if participant is None:
        raise HTTPException(status_code=401, detail="Your session is no longer active.")
    return participant


def _get_game_state(cursor: Any) -> tuple[Any, ...]:
    cursor.execute(
        """
        SELECT phase, started_at, countdown_ends_at, voting_ended_at
        FROM public.game_state
        WHERE id = 1
        """
    )
    state = cursor.fetchone()
    if state is None:
        raise RuntimeError("Game state is not initialized.")
    return state


def _sync_game_phase(cursor: Any) -> str:
    cursor.execute("SELECT NOW()")
    now: datetime = cursor.fetchone()[0]
    phase, started_at, countdown_ends_at, voting_ended_at = _get_game_state(cursor)

    if phase == "countdown" and countdown_ends_at <= now:
        phase = "decorate"
        started_at = countdown_ends_at
        cursor.execute(
            """
            UPDATE public.game_state
            SET phase = 'decorate', started_at = %s
            WHERE id = 1
            """,
            (started_at,),
        )

    if phase == "decorate" and started_at is not None and now >= started_at + GAME_DURATION:
        phase = "locked"
        cursor.execute(
            "UPDATE public.game_state SET phase = 'locked' WHERE id = 1"
        )

    if phase == "locked":
        cursor.execute(
            """
            SELECT COUNT(*) = COUNT(*) FILTER (WHERE shared = TRUE)
            FROM public.rooms
            """
        )
        all_shared = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM public.rooms")
        room_count = cursor.fetchone()[0]
        if room_count > 0 and all_shared:
            phase = "voting"
            cursor.execute(
                "UPDATE public.game_state SET phase = 'voting' WHERE id = 1"
            )

    if phase == "voting":
        cursor.execute(
            """
            SELECT COUNT(*)
            FROM public.rooms
            WHERE shared = TRUE
            """
        )
        shared_count = cursor.fetchone()[0]
        cursor.execute(
            "SELECT COUNT(*) FROM public.votes"
        )
        vote_count = cursor.fetchone()[0]
        required_votes = shared_count * max(shared_count - 1, 0)
        if required_votes == 0 or vote_count >= required_votes:
            phase = "results"
            voting_ended_at = now
            cursor.execute(
                """
                UPDATE public.game_state
                SET phase = 'results', voting_ended_at = %s
                WHERE id = 1
                """,
                (voting_ended_at,),
            )

    return phase


def _require_phase(cursor: Any, allowed: set[str]) -> str:
    phase = _sync_game_phase(cursor)
    if phase not in allowed:
        raise HTTPException(
            status_code=409,
            detail=f"This action is not available during the {phase} phase.",
        )
    return phase


def _room_for_participant(cursor: Any, participant_id: int) -> tuple[Any, ...] | None:
    cursor.execute(
        """
        SELECT room_id, owner_participant_id, join_number, shared
        FROM public.rooms
        WHERE owner_participant_id = %s
        """,
        (participant_id,),
    )
    return cursor.fetchone()


def _layout(cursor: Any, room_id: uuid.UUID) -> list[dict[str, Any]]:
    cursor.execute(
        """
        SELECT item_instance_id, item_id, placed, x, y, z
        FROM public.inventory_items
        WHERE room_id = %s
        ORDER BY z, bought_at
        """,
        (str(room_id),),
    )
    return [
        {
            "item_instance_id": str(row[0]),
            "item_id": row[1],
            "placed": row[2],
            "x": float(row[3]) if row[3] is not None else None,
            "y": float(row[4]) if row[4] is not None else None,
            "z": row[5],
        }
        for row in cursor.fetchall()
    ]


def _normalize_answer(value: str) -> str:
    return " ".join(value.strip().casefold().split())


def _challenge_options(challenge_id: str, options: list[str] | None) -> list[str] | None:
    if options is None:
        return None
    shuffled = list(options)
    seed = hashlib.sha256(challenge_id.encode("ascii")).digest()
    random.Random(seed).shuffle(shuffled)
    return shuffled


def _challenge_reward(difficulty: str) -> int:
    return REWARD_BY_DIFFICULTY[difficulty]


def _catalog_payload() -> list[dict[str, Any]]:
    return [
        {
            "id": item_id,
            "name": item[0],
            "shelf": item[1],
            "price": item[2],
            "w": item[3],
            "h": item[4],
        }
        for item_id, item in CATALOG.items()
    ]


def initialize_game_database() -> None:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                ALTER TABLE public.participants_info
                ADD COLUMN IF NOT EXISTS participant_id BIGSERIAL
                """
            )
            cursor.execute(
                """
                ALTER TABLE public.participants_info
                ADD COLUMN IF NOT EXISTS display_name VARCHAR(20),
                ADD COLUMN IF NOT EXISTS section VARCHAR(8),
                ADD COLUMN IF NOT EXISTS avatar_id VARCHAR(32),
                ADD COLUMN IF NOT EXISTS join_number SMALLINT,
                ADD COLUMN IF NOT EXISTS wallet SMALLINT,
                ADD COLUMN IF NOT EXISTS session_token_hash TEXT,
                ADD COLUMN IF NOT EXISTS created_profile BOOLEAN NOT NULL DEFAULT FALSE,
                ADD COLUMN IF NOT EXISTS joined_at TIMESTAMPTZ,
                ADD COLUMN IF NOT EXISTS shared BOOLEAN NOT NULL DEFAULT FALSE
                """
            )
            cursor.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS participants_info_participant_id_key
                ON public.participants_info (participant_id)
                """
            )
            cursor.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS participants_info_session_token_key
                ON public.participants_info (session_token_hash)
                WHERE session_token_hash IS NOT NULL
                """
            )
            cursor.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS participants_info_join_number_key
                ON public.participants_info (join_number)
                WHERE join_number IS NOT NULL
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS public.game_state (
                    id SMALLINT PRIMARY KEY CHECK (id = 1),
                    phase VARCHAR(16) NOT NULL,
                    started_at TIMESTAMPTZ,
                    countdown_ends_at TIMESTAMPTZ,
                    voting_ended_at TIMESTAMPTZ
                )
                """
            )
            cursor.execute(
                """
                INSERT INTO public.game_state (id, phase)
                VALUES (1, 'lobby')
                ON CONFLICT (id) DO NOTHING
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS public.rooms (
                    room_id UUID PRIMARY KEY,
                    owner_participant_id BIGINT NOT NULL UNIQUE
                        REFERENCES public.participants_info(participant_id) ON DELETE CASCADE,
                    join_number SMALLINT NOT NULL,
                    shared BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS public.inventory_items (
                    item_instance_id UUID PRIMARY KEY,
                    room_id UUID NOT NULL REFERENCES public.rooms(room_id) ON DELETE CASCADE,
                    item_id VARCHAR(3) NOT NULL,
                    placed BOOLEAN NOT NULL DEFAULT FALSE,
                    x NUMERIC(6,3),
                    y NUMERIC(6,3),
                    z SMALLINT NOT NULL DEFAULT 0,
                    bought_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )
            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS inventory_items_room_idx
                ON public.inventory_items (room_id, z)
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS public.game_purchase_keys (
                    participant_id BIGINT NOT NULL
                        REFERENCES public.participants_info(participant_id) ON DELETE CASCADE,
                    idempotency_key VARCHAR(80) NOT NULL,
                    item_instance_id UUID NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (participant_id, idempotency_key)
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS public.challenges (
                    challenge_id VARCHAR(4) PRIMARY KEY,
                    type VARCHAR(12) NOT NULL,
                    difficulty VARCHAR(8) NOT NULL,
                    question TEXT NOT NULL,
                    options JSONB,
                    answer TEXT NOT NULL,
                    alt_answers JSONB NOT NULL DEFAULT '[]'::JSONB,
                    explanation TEXT
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS public.challenge_attempts (
                    participant_id BIGINT NOT NULL
                        REFERENCES public.participants_info(participant_id) ON DELETE CASCADE,
                    challenge_id VARCHAR(4) NOT NULL
                        REFERENCES public.challenges(challenge_id),
                    status VARCHAR(12) NOT NULL,
                    opened_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    answered_at TIMESTAMPTZ,
                    result VARCHAR(12),
                    PRIMARY KEY (participant_id, challenge_id)
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS public.votes (
                    voter_participant_id BIGINT NOT NULL
                        REFERENCES public.participants_info(participant_id) ON DELETE CASCADE,
                    room_id UUID NOT NULL REFERENCES public.rooms(room_id) ON DELETE CASCADE,
                    score SMALLINT NOT NULL CHECK (score BETWEEN 1 AND 10),
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (voter_participant_id, room_id)
                )
                """
            )
            cursor.executemany(
                """
                INSERT INTO public.challenges
                    (challenge_id, type, difficulty, question, options, answer, alt_answers, explanation)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (challenge_id) DO NOTHING
                """,
                [
                    (
                        challenge_id,
                        kind,
                        difficulty,
                        question,
                        Json(options) if options is not None else None,
                        answer,
                        Json(alternates),
                        explanation,
                    )
                    for challenge_id, kind, difficulty, question, options, answer, alternates, explanation in CHALLENGES
                ],
            )


router = APIRouter(prefix="/api")


@router.post("/login")
def game_login(request: LoginRequest) -> dict[str, Any]:
    token = secrets.token_urlsafe(32)
    with connect_database() as connection:
        with connection.cursor() as cursor:
            phase = _sync_game_phase(cursor)
            cursor.execute(
                """
                SELECT participant_id, created_profile
                FROM public.participants_info
                WHERE pass_key = %s
                """,
                (int(request.code),),
            )
            participant = cursor.fetchone()
            if participant is None:
                raise HTTPException(status_code=401, detail="Wrong pass code")
            participant_id, profile_created = participant
            if phase != "lobby" and not profile_created:
                raise HTTPException(
                    status_code=409,
                    detail="The game has already started.",
                )
            cursor.execute(
                """
                UPDATE public.participants_info
                SET session_token_hash = %s
                WHERE participant_id = %s
                """,
                (_token_hash(token), participant_id),
            )
            if profile_created and phase == "lobby":
                cursor.execute(
                    """
                    SELECT joined_at
                    FROM public.participants_info
                    WHERE participant_id = %s
                    """,
                    (participant_id,),
                )
                if cursor.fetchone()[0] is None:
                    cursor.execute("SELECT pg_advisory_xact_lock(hashtext('deck-the-room-lobby'))")
                    cursor.execute(
                        "SELECT COALESCE(MAX(join_number), 0) + 1 FROM public.participants_info"
                    )
                    join_number = cursor.fetchone()[0]
                    cursor.execute(
                        """
                        UPDATE public.participants_info
                        SET join_number = %s, joined_at = NOW()
                        WHERE participant_id = %s
                        """,
                        (join_number, participant_id),
                    )
    return {"token": token, "profile_created": profile_created}


@router.post("/admin/login")
def admin_login(request: AdminLoginRequest) -> dict[str, str]:
    if not hmac.compare_digest(request.password, ADMIN_PASSWORD):
        raise HTTPException(status_code=401, detail="Wrong admin password")
    issued_at = int(datetime.now(timezone.utc).timestamp())
    payload = f"admin:{issued_at}"
    signature = hmac.new(
        ADMIN_SECRET.encode("utf-8"),
        payload.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return {"token": f"{payload}.{signature}"}


@router.post("/profile")
def save_profile(
    request: ProfileRequest,
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, bool]:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            participant = _get_participant(cursor, authorization)
            participant_id = participant[0]
            _require_phase(cursor, {"lobby"})
            if participant[9]:
                raise HTTPException(status_code=409, detail="Profile is already saved.")
            cursor.execute("SELECT pg_advisory_xact_lock(hashtext('deck-the-room-lobby'))")
            cursor.execute(
                "SELECT COALESCE(MAX(join_number), 0) + 1 FROM public.participants_info"
            )
            join_number = cursor.fetchone()[0]
            cursor.execute(
                """
                UPDATE public.participants_info
                SET display_name = %s, section = %s, avatar_id = %s,
                    join_number = %s, created_profile = TRUE, joined_at = NOW()
                WHERE participant_id = %s
                """,
                (
                    request.display_name,
                    request.section,
                    request.avatar_id,
                    join_number,
                    participant_id,
                ),
            )
    return {"saved": True}


@router.get("/state")
def game_state(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            phase = _sync_game_phase(cursor)
            try:
                participant = _get_participant(cursor, authorization)
            except HTTPException:
                if phase == "ended":
                    return {"phase": "ended", "server_time": _iso(datetime.now(timezone.utc))}
                raise

            participant_id, name, email, pass_key, display_name, section, avatar_id, join_number, wallet, profile_created, joined_at, shared = participant
            cursor.execute(
                "SELECT COUNT(*) FROM public.participants_info WHERE joined_at IS NOT NULL"
            )
            lobby_count = cursor.fetchone()[0]
            room = _room_for_participant(cursor, participant_id)
            layout = _layout(cursor, room[0]) if room else []
            phase, started_at, countdown_ends_at, voting_ended_at = _get_game_state(cursor)
            return {
                "phase": phase,
                "server_time": _iso(datetime.now(timezone.utc)),
                "countdown_ends_at": _iso(countdown_ends_at),
                "ends_at": _iso(started_at + GAME_DURATION) if started_at else None,
                "voting_ended_at": _iso(voting_ended_at),
                "wallet": wallet,
                "layout": layout,
                "lobby_count": lobby_count,
                "sections": list(SECTIONS),
                "me": {
                    "participant_id": participant_id,
                    "name": display_name or name,
                    "display_name": display_name,
                    "section": section,
                    "avatar_id": avatar_id,
                    "join_number": join_number,
                    "profile_created": profile_created,
                    "shared": shared,
                },
            }


@router.get("/store")
def game_store() -> dict[str, Any]:
    return {"items": _catalog_payload()}


@router.post("/buy")
def buy_decoration(
    request: BuyRequest,
    authorization: str | None = Header(default=None, alias="Authorization"),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    if not idempotency_key or len(idempotency_key) > 80:
        raise HTTPException(status_code=400, detail="An idempotency key is required.")
    with connect_database() as connection:
        with connection.cursor() as cursor:
            participant = _get_participant(cursor, authorization)
            participant_id = participant[0]
            _require_phase(cursor, {"decorate"})
            room = _room_for_participant(cursor, participant_id)
            if room is None:
                raise HTTPException(status_code=409, detail="Your room is not ready.")
            cursor.execute(
                """
                SELECT wallet
                FROM public.participants_info
                WHERE participant_id = %s
                FOR UPDATE
                """,
                (participant_id,),
            )
            wallet = cursor.fetchone()[0]
            price = CATALOG[request.item_id][2]
            if wallet < price:
                raise HTTPException(status_code=409, detail="Not enough Ginger Bells.")
            cursor.execute(
                """
                SELECT 1 FROM public.game_purchase_keys
                WHERE participant_id = %s AND idempotency_key = %s
                """,
                (participant_id, idempotency_key),
            )
            if cursor.fetchone() is not None:
                raise HTTPException(status_code=409, detail="This purchase was already submitted.")
            item_instance_id = uuid.uuid4()
            cursor.execute(
                """
                INSERT INTO public.inventory_items
                    (item_instance_id, room_id, item_id, placed, z)
                VALUES (%s, %s, %s, FALSE, 0)
                """,
                (str(item_instance_id), room[0], request.item_id),
            )
            cursor.execute(
                """
                INSERT INTO public.game_purchase_keys
                    (participant_id, idempotency_key, item_instance_id)
                VALUES (%s, %s, %s)
                """,
                (participant_id, idempotency_key, str(item_instance_id)),
            )
            wallet -= price
            cursor.execute(
                """
                UPDATE public.participants_info
                SET wallet = %s
                WHERE participant_id = %s
                """,
                (wallet, participant_id),
            )
    return {
        "wallet": wallet,
        "item": {
            "item_instance_id": str(item_instance_id),
            "item_id": request.item_id,
            "placed": False,
            "x": None,
            "y": None,
            "z": 0,
        },
    }


@router.patch("/layout")
def save_layout(
    layout: list[LayoutItem],
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    if len(layout) > 100:
        raise HTTPException(status_code=400, detail="Too many layout items.")
    with connect_database() as connection:
        with connection.cursor() as cursor:
            participant = _get_participant(cursor, authorization)
            _require_phase(cursor, {"decorate"})
            room = _room_for_participant(cursor, participant[0])
            if room is None:
                raise HTTPException(status_code=409, detail="Your room is not ready.")
            for item in layout:
                cursor.execute(
                    """
                    SELECT item_id
                    FROM public.inventory_items
                    WHERE item_instance_id = %s AND room_id = %s
                    FOR UPDATE
                    """,
                    (str(item.item_instance_id), str(room[0])),
                )
                row = cursor.fetchone()
                if row is None:
                    raise HTTPException(status_code=404, detail="Decoration not found.")
                item_id = row[0]
                _, _, _, width, height = CATALOG[item_id]
                x = min(max(float(item.x), -0.7 * width), 100 - 0.3 * width)
                y = min(max(float(item.y), -0.7 * height), 100 - 0.3 * height)
                cursor.execute(
                    """
                    UPDATE public.inventory_items
                    SET placed = TRUE, x = %s, y = %s, z = %s
                    WHERE item_instance_id = %s AND room_id = %s
                    """,
                    (x, y, item.z, str(item.item_instance_id), str(room[0])),
                )
            layout_payload = _layout(cursor, room[0])
    return {"layout": layout_payload}


@router.post("/remove")
def remove_decoration(
    request: RemoveRequest,
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            participant = _get_participant(cursor, authorization)
            participant_id = participant[0]
            _require_phase(cursor, {"decorate"})
            room = _room_for_participant(cursor, participant_id)
            if room is None:
                raise HTTPException(status_code=409, detail="Your room is not ready.")
            cursor.execute(
                """
                SELECT item_id, placed
                FROM public.inventory_items
                WHERE item_instance_id = %s AND room_id = %s
                FOR UPDATE
                """,
                (str(request.item_instance_id), str(room[0])),
            )
            item = cursor.fetchone()
            if item is None or not item[1]:
                raise HTTPException(status_code=404, detail="Placed decoration not found.")
            price = CATALOG[item[0]][2]
            refund = price * 20 // 100
            cursor.execute(
                """
                DELETE FROM public.inventory_items
                WHERE item_instance_id = %s AND room_id = %s
                """,
                (str(request.item_instance_id), str(room[0])),
            )
            cursor.execute(
                """
                UPDATE public.participants_info
                SET wallet = LEAST(wallet + %s, %s)
                WHERE participant_id = %s
                RETURNING wallet
                """,
                (refund, WALLET_CAP, participant_id),
            )
            wallet = cursor.fetchone()[0]
    return {"wallet": wallet, "refund": refund}


@router.get("/challenges")
def challenge_list(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            participant = _get_participant(cursor, authorization)
            _require_phase(cursor, {"decorate"})
            cursor.execute(
                """
                SELECT c.challenge_id, c.type, c.difficulty,
                       a.status IS NOT NULL AS has_attempt
                FROM public.challenges c
                LEFT JOIN public.challenge_attempts a
                  ON a.challenge_id = c.challenge_id
                 AND a.participant_id = %s
                WHERE a.challenge_id IS NULL OR a.status = 'in_progress'
                ORDER BY c.challenge_id
                """,
                (participant[0],),
            )
            challenges = [
                {
                    "id": row[0],
                    "type": row[1],
                    "difficulty": row[2],
                    "reward": _challenge_reward(row[2]),
                    "in_progress": row[3],
                }
                for row in cursor.fetchall()
            ]
            cursor.execute(
                """
                SELECT COUNT(*)
                FROM public.challenge_attempts
                WHERE participant_id = %s
                  AND status IN ('answered', 'timed_out')
                """,
                (participant[0],),
            )
            answered = cursor.fetchone()[0]
    return {"challenges": challenges, "left": 60 - answered, "total": 60}


@router.post("/challenges/{challenge_id}/open")
def open_challenge(
    challenge_id: str,
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            participant = _get_participant(cursor, authorization)
            participant_id = participant[0]
            _require_phase(cursor, {"decorate"})
            cursor.execute(
                """
                SELECT type, difficulty, question, options
                FROM public.challenges
                WHERE challenge_id = %s
                """,
                (challenge_id,),
            )
            challenge = cursor.fetchone()
            if challenge is None:
                raise HTTPException(status_code=404, detail="Challenge not found.")
            cursor.execute(
                """
                SELECT status, opened_at
                FROM public.challenge_attempts
                WHERE participant_id = %s AND challenge_id = %s
                FOR UPDATE
                """,
                (participant_id, challenge_id),
            )
            attempt = cursor.fetchone()
            cursor.execute("SELECT NOW()")
            now = cursor.fetchone()[0]
            if attempt is not None:
                status, opened_at = attempt
                if status in {"answered", "timed_out"}:
                    raise HTTPException(status_code=409, detail="Challenge already answered.")
                if now >= opened_at + CHALLENGE_DURATION:
                    cursor.execute(
                        """
                        UPDATE public.challenge_attempts
                        SET status = 'timed_out', answered_at = NOW(), result = 'timed_out'
                        WHERE participant_id = %s AND challenge_id = %s
                        """,
                        (participant_id, challenge_id),
                    )
                    cursor.execute(
                        """
                        UPDATE public.participants_info
                        SET wallet = GREATEST(wallet - 10, 0)
                        WHERE participant_id = %s
                        RETURNING wallet
                        """,
                        (participant_id,),
                    )
                    raise HTTPException(status_code=409, detail="Time expired.")
                deadline = opened_at + CHALLENGE_DURATION
            else:
                cursor.execute(
                    """
                    INSERT INTO public.challenge_attempts
                        (participant_id, challenge_id, status)
                    VALUES (%s, %s, 'in_progress')
                    """,
                    (participant_id, challenge_id),
                )
                deadline = now + CHALLENGE_DURATION
            kind, difficulty, question, options = challenge
            options_value = list(options) if options is not None else None
            seconds_left = max(0, int((deadline - now).total_seconds()))
    return {
        "id": challenge_id,
        "type": kind,
        "difficulty": difficulty,
        "reward": _challenge_reward(difficulty),
        "question": question,
        "options": _challenge_options(challenge_id, options_value),
        "deadline": _iso(deadline),
        "seconds_left": seconds_left,
    }


@router.post("/challenges/{challenge_id}/answer")
def answer_challenge(
    challenge_id: str,
    request: AnswerRequest,
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            participant = _get_participant(cursor, authorization)
            participant_id = participant[0]
            _require_phase(cursor, {"decorate"})
            cursor.execute(
                """
                SELECT type, difficulty, answer, alt_answers
                FROM public.challenges
                WHERE challenge_id = %s
                """,
                (challenge_id,),
            )
            challenge = cursor.fetchone()
            if challenge is None:
                raise HTTPException(status_code=404, detail="Challenge not found.")
            cursor.execute(
                """
                SELECT status, opened_at
                FROM public.challenge_attempts
                WHERE participant_id = %s AND challenge_id = %s
                FOR UPDATE
                """,
                (participant_id, challenge_id),
            )
            attempt = cursor.fetchone()
            if attempt is None or attempt[0] != "in_progress":
                raise HTTPException(status_code=409, detail="Open this challenge first.")
            cursor.execute("SELECT NOW()")
            now = cursor.fetchone()[0]
            timed_out = now >= attempt[1] + CHALLENGE_DURATION
            kind, difficulty, answer, alt_answers = challenge
            normalized_answer = _normalize_answer(request.answer)
            accepted = {_normalize_answer(answer)}
            accepted.update(_normalize_answer(item) for item in (alt_answers or []))
            correct = not timed_out and normalized_answer in accepted
            cursor.execute(
                """
                SELECT wallet
                FROM public.participants_info
                WHERE participant_id = %s
                FOR UPDATE
                """,
                (participant_id,),
            )
            wallet = cursor.fetchone()[0]
            if correct:
                delta = min(_challenge_reward(difficulty), WALLET_CAP - wallet)
            else:
                delta = -min(10, wallet)
            wallet = max(0, min(WALLET_CAP, wallet + delta))
            cursor.execute(
                """
                UPDATE public.participants_info
                SET wallet = %s
                WHERE participant_id = %s
                """,
                (wallet, participant_id),
            )
            cursor.execute(
                """
                UPDATE public.challenge_attempts
                SET status = %s, answered_at = NOW(), result = %s
                WHERE participant_id = %s AND challenge_id = %s
                """,
                (
                    "timed_out" if timed_out else "answered",
                    "timed_out" if timed_out else ("correct" if correct else "wrong"),
                    participant_id,
                    challenge_id,
                ),
            )
    return {
        "correct": correct,
        "timed_out": timed_out,
        "delta": delta,
        "wallet": wallet,
    }


@router.post("/share")
def share_room(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            participant = _get_participant(cursor, authorization)
            participant_id = participant[0]
            _require_phase(cursor, {"locked"})
            room = _room_for_participant(cursor, participant_id)
            if room is None:
                raise HTTPException(status_code=409, detail="Your room is not ready.")
            cursor.execute(
                """
                UPDATE public.rooms SET shared = TRUE WHERE room_id = %s
                """,
                (str(room[0]),),
            )
            cursor.execute(
                """
                UPDATE public.participants_info SET shared = TRUE
                WHERE participant_id = %s
                """,
                (participant_id,),
            )
            phase = _sync_game_phase(cursor)
            cursor.execute(
                "SELECT COUNT(*) FROM public.rooms WHERE shared = TRUE"
            )
            shared_count = cursor.fetchone()[0]
    return {"shared": True, "phase": phase, "shared_count": shared_count}


@router.get("/gallery")
def gallery(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            participant = _get_participant(cursor, authorization)
            participant_id = participant[0]
            _require_phase(cursor, {"locked", "voting"})
            if not participant[11]:
                raise HTTPException(status_code=409, detail="Share your room first.")
            cursor.execute(
                """
                SELECT r.room_id
                FROM public.rooms r
                WHERE r.shared = TRUE AND r.owner_participant_id <> %s
                ORDER BY r.room_id
                """,
                (participant_id,),
            )
            room_ids = [row[0] for row in cursor.fetchall()]
            seed = hashlib.sha256(f"{participant_id}:{':'.join(map(str, room_ids))}".encode()).digest()
            random.Random(seed).shuffle(room_ids)
            rooms = []
            for index, room_id in enumerate(room_ids, start=1):
                cursor.execute(
                    "SELECT 1 FROM public.votes WHERE voter_participant_id = %s AND room_id = %s",
                    (participant_id, room_id),
                )
                rooms.append(
                    {
                        "room_id": str(room_id),
                        "display_code": f"Room {index}",
                        "layout": _layout(cursor, room_id),
                        "rated": cursor.fetchone() is not None,
                    }
                )
            cursor.execute(
                """
                SELECT COUNT(*)
                FROM public.votes
                WHERE voter_participant_id = %s
                """,
                (participant_id,),
            )
            rated = cursor.fetchone()[0]
    return {"rooms": rooms, "rated": rated, "total": len(rooms)}


@router.post("/vote")
def cast_vote(
    request: VoteRequest,
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            participant = _get_participant(cursor, authorization)
            participant_id = participant[0]
            _require_phase(cursor, {"voting"})
            cursor.execute(
                """
                SELECT owner_participant_id, shared
                FROM public.rooms
                WHERE room_id = %s
                """,
                (str(request.room_id),),
            )
            room = cursor.fetchone()
            if room is None or not room[1]:
                raise HTTPException(status_code=404, detail="Room not found.")
            if room[0] == participant_id:
                raise HTTPException(status_code=403, detail="You cannot rate your own room.")
            try:
                cursor.execute(
                    """
                    INSERT INTO public.votes
                        (voter_participant_id, room_id, score)
                    VALUES (%s, %s, %s)
                    """,
                    (participant_id, str(request.room_id), request.score),
                )
            except errors.UniqueViolation:
                raise HTTPException(status_code=409, detail="This room was already rated.") from None
            phase = _sync_game_phase(cursor)
    return {"saved": True, "phase": phase}


def _rankings(cursor: Any) -> list[dict[str, Any]]:
    cursor.execute(
        """
        SELECT r.room_id, p.display_name, p.avatar_id, p.section,
               COALESCE(AVG(v.score), 0) AS average
        FROM public.rooms r
        JOIN public.participants_info p
          ON p.participant_id = r.owner_participant_id
        LEFT JOIN public.votes v ON v.room_id = r.room_id
        WHERE r.shared = TRUE
        GROUP BY r.room_id, p.display_name, p.avatar_id, p.section
        """
    )
    rows = cursor.fetchall()
    rankings = []
    for room_id, name, avatar, section, average in rows:
        cursor.execute(
            """
            SELECT item_id
            FROM public.inventory_items
            WHERE room_id = %s AND placed = TRUE
            """,
            (room_id,),
        )
        decoration_value = sum(CATALOG[row[0]][2] for row in cursor.fetchall())
        rankings.append(
            {
                "display_name": name,
                "avatar_id": avatar,
                "section": section,
                "average": round(float(average), 1),
                "decoration_value": decoration_value,
            }
        )
    rankings.sort(
        key=lambda row: (-row["average"], -row["decoration_value"], row["display_name"])
    )
    previous: tuple[float, int] | None = None
    rank = 0
    for index, row in enumerate(rankings, start=1):
        score_key = (row["average"], row["decoration_value"])
        if score_key != previous:
            rank = index
            previous = score_key
        row["rank"] = rank
    return rankings


@router.get("/results")
def game_results(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    with connect_database() as connection:
        with connection.cursor() as cursor:
            _get_participant(cursor, authorization)
            _require_phase(cursor, {"results", "ended"})
            rankings = _rankings(cursor)
    return {"ranking": rankings}


@router.get("/admin/state")
def admin_state(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    _admin_token(authorization)
    with connect_database() as connection:
        with connection.cursor() as cursor:
            phase = _sync_game_phase(cursor)
            cursor.execute(
                """
                SELECT participant_id, join_number, display_name, section, avatar_id, joined_at
                FROM public.participants_info
                WHERE joined_at IS NOT NULL
                ORDER BY join_number
                """
            )
            players = [
                {
                    "participant_id": row[0],
                    "join_number": row[1],
                    "display_name": row[2],
                    "section": row[3],
                    "avatar_id": row[4],
                    "joined_at": _iso(row[5]),
                }
                for row in cursor.fetchall()
            ]
            counts = {phase: len(players)} if players else {}
            cursor.execute(
                "SELECT COUNT(*) FROM public.rooms WHERE shared = TRUE"
            )
            shared_count = cursor.fetchone()[0]
            cursor.execute(
                """
                SELECT COALESCE(AVG(answered), 0)
                FROM (
                    SELECT p.participant_id,
                           COUNT(a.challenge_id) FILTER (
                               WHERE a.status IN ('answered', 'timed_out')
                           ) AS answered
                    FROM public.participants_info p
                    LEFT JOIN public.challenge_attempts a
                      ON a.participant_id = p.participant_id
                    WHERE p.joined_at IS NOT NULL
                    GROUP BY p.participant_id
                ) progress
                """
            )
            average_progress = float(cursor.fetchone()[0])
            phase, started_at, countdown_ends_at, voting_ended_at = _get_game_state(cursor)
    return {
        "phase": phase,
        "players": players,
        "lobby_count": len(players),
        "counts_by_phase": counts,
        "shared_count": shared_count,
        "avg_challenges_answered": round(average_progress, 1),
        "server_time": _iso(datetime.now(timezone.utc)),
        "countdown_ends_at": _iso(countdown_ends_at),
        "ends_at": _iso(started_at + GAME_DURATION) if started_at else None,
    }


@router.post("/admin/start")
def admin_start(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    _admin_token(authorization)
    with connect_database() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(hashtext('deck-the-room-start'))")
            phase = _sync_game_phase(cursor)
            if phase != "lobby":
                raise HTTPException(status_code=409, detail="The game has already started.")
            cursor.execute(
                """
                DELETE FROM public.votes;
                DELETE FROM public.inventory_items;
                DELETE FROM public.rooms;
                DELETE FROM public.challenge_attempts;
                DELETE FROM public.game_purchase_keys;
                """
            )
            cursor.execute(
                """
                SELECT participant_id, join_number
                FROM public.participants_info
                WHERE joined_at IS NOT NULL AND created_profile = TRUE
                ORDER BY join_number
                FOR UPDATE
                """
            )
            players = cursor.fetchall()
            if not players:
                raise HTTPException(status_code=409, detail="No players are in the lobby.")
            cursor.execute("SELECT NOW()")
            now = cursor.fetchone()[0]
            countdown_ends_at = now + COUNTDOWN_DURATION
            for participant_id, join_number in players:
                cursor.execute(
                    """
                    INSERT INTO public.rooms
                        (room_id, owner_participant_id, join_number)
                    VALUES (%s, %s, %s)
                    """,
                    (str(uuid.uuid4()), participant_id, join_number),
                )
                cursor.execute(
                    """
                    UPDATE public.participants_info
                    SET wallet = %s, shared = FALSE
                    WHERE participant_id = %s
                    """,
                    (STARTING_WALLET, participant_id),
                )
            cursor.execute(
                """
                UPDATE public.game_state
                SET phase = 'countdown',
                    started_at = NULL,
                    countdown_ends_at = %s,
                    voting_ended_at = NULL
                WHERE id = 1
                """,
                (countdown_ends_at,),
            )
    return {"phase": "countdown", "countdown_ends_at": _iso(countdown_ends_at)}


@router.post("/admin/end-voting")
def admin_end_voting(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, bool]:
    _admin_token(authorization)
    with connect_database() as connection:
        with connection.cursor() as cursor:
            phase = _require_phase(cursor, {"voting", "locked"})
            cursor.execute(
                """
                UPDATE public.game_state
                SET phase = 'results', voting_ended_at = NOW()
                WHERE id = 1
                """
            )
    return {"ended": True}


@router.post("/admin/end-session")
def admin_end_session(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, bool]:
    _admin_token(authorization)
    with connect_database() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                DELETE FROM public.votes;
                DELETE FROM public.inventory_items;
                DELETE FROM public.rooms;
                DELETE FROM public.challenge_attempts;
                DELETE FROM public.game_purchase_keys;
                UPDATE public.participants_info
                SET display_name = NULL, section = NULL, avatar_id = NULL,
                    join_number = NULL, wallet = NULL, session_token_hash = NULL,
                    created_profile = FALSE, joined_at = NULL, shared = FALSE;
                UPDATE public.game_state
                SET phase = 'ended', started_at = NULL,
                    countdown_ends_at = NULL, voting_ended_at = NULL
                WHERE id = 1;
                """
            )
    return {"ended": True}


@router.post("/admin/restart")
def admin_restart(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, bool]:
    _admin_token(authorization)
    with connect_database() as connection:
        with connection.cursor() as cursor:
            _require_phase(cursor, {"ended"})
            cursor.execute(
                """
                DELETE FROM public.votes;
                DELETE FROM public.inventory_items;
                DELETE FROM public.rooms;
                DELETE FROM public.challenge_attempts;
                DELETE FROM public.game_purchase_keys;
                UPDATE public.game_state
                SET phase = 'lobby', started_at = NULL,
                    countdown_ends_at = NULL, voting_ended_at = NULL
                WHERE id = 1
                """
            )
    return {"restarted": True}


@router.post("/admin/remove")
def admin_remove_player(
    request: AdminRemoveRequest,
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, bool]:
    _admin_token(authorization)
    with connect_database() as connection:
        with connection.cursor() as cursor:
            _require_phase(cursor, {"lobby"})
            cursor.execute(
                """
                UPDATE public.participants_info
                SET join_number = NULL, joined_at = NULL, session_token_hash = NULL
                WHERE join_number = %s
                RETURNING participant_id
                """,
                (request.join_number,),
            )
            if cursor.fetchone() is None:
                raise HTTPException(status_code=404, detail="Player not found.")
    return {"removed": True}


@router.get("/admin/codes")
def admin_codes(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    _admin_token(authorization)
    with connect_database() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT pass_key, name
                FROM public.participants_info
                WHERE pass_key IS NOT NULL
                ORDER BY pass_key
                """
            )
            codes = [{"pass_code": str(row[0]), "name": row[1]} for row in cursor.fetchall()]
    return {"codes": codes}


@router.get("/admin/results.csv")
def admin_results_csv(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> Response:
    _admin_token(authorization)
    with connect_database() as connection:
        with connection.cursor() as cursor:
            _require_phase(cursor, {"results", "ended"})
            rankings = _rankings(cursor)
    lines = ["rank,display_name,section,average,decoration_value"]
    for row in rankings:
        name = row["display_name"].replace('"', '""')
        section = row["section"].replace('"', '""')
        lines.append(
            f'{row["rank"]},"{name}","{section}",{row["average"]},{row["decoration_value"]}'
        )
    return Response(
        "\n".join(lines) + "\n",
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="deck-the-room-results.csv"'},
    )
