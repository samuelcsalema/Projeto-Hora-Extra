"""
main.py – School Overtime Management System  (FastAPI)
=======================================================
Required packages
-----------------
  pip install fastapi "uvicorn[standard]" sqlalchemy psycopg2-binary \\
              "passlib[bcrypt]" "python-jose[cryptography]" "pydantic[email]"

Run
---
  uvicorn main:app --reload

Environment variables
---------------------
  DATABASE_URL              postgresql://user:pass@host:port/dbname
  SECRET_KEY                long random string – MUST be changed in production
  ACCESS_TOKEN_EXPIRE_HOURS default 8

Router summary
--------------
  /auth          login, create-user (auto-password), password-recovery, profile
  /overtime      CRUD + soft-cancel with 2-hour Secretary rule
  /notifications unread fetch, mark-as-read
"""

from __future__ import annotations

import os
import secrets
import string
from contextlib import asynccontextmanager
from datetime import date, datetime, time, timedelta
from typing import Annotated, List, Optional

from fastapi import APIRouter, Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from models import (
    Base,
    InAppNotification,
    LessonStatus,
    LessonType,
    OvertimeLesson,
    User,
    UserRole,
    UserStatus,
)


# ══════════════════════════════════════════════════════════════════════════════
# §1  Configuration
# ══════════════════════════════════════════════════════════════════════════════

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://postgres:postgres@localhost:5432/school_overtime",
)
SECRET_KEY                = os.getenv("SECRET_KEY", "CHANGE-ME-IN-PRODUCTION-USE-SECRETS")
ALGORITHM                 = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = int(os.getenv("ACCESS_TOKEN_EXPIRE_HOURS", "8"))

# Secretary must cancel a lesson AT LEAST this many hours before it starts
CANCEL_CUTOFF_HOURS: int = 2

# In-memory e-mail log – replace with SMTP / SendGrid / SES in production
_EMAIL_LOG: list[dict] = []

SCHOOL_OPEN_TIME  = time(8, 0)
SCHOOL_CLOSE_TIME = time(21, 20)

# ══════════════════════════════════════════════════════════════════════════════
# §2  Database
# ══════════════════════════════════════════════════════════════════════════════

engine       = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db():
    """FastAPI dependency: yields a SQLAlchemy session and closes it afterwards."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Shorthand type alias used in every endpoint signature
DB = Annotated[Session, Depends(get_db)]


# ══════════════════════════════════════════════════════════════════════════════
# §3  Security utilities
# ══════════════════════════════════════════════════════════════════════════════

_pwd_ctx      = CryptContext(schemes=["bcrypt"], deprecated="auto")
_oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def hash_password(plain: str) -> str:
    return _pwd_ctx.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    return _pwd_ctx.verify(plain, hashed)


def generate_random_password(length: int = 12) -> str:
    """Return a cryptographically secure random password."""
    alphabet = string.ascii_letters + string.digits + "!@#$%&*"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def create_access_token(subject: str) -> str:
    """Encode a JWT with the user's CPF as subject ('sub' claim)."""
    expire  = datetime.utcnow() + timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)
    payload = {"sub": subject, "exp": expire}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def _mock_send_email(to: str, subject: str, body: str) -> None:
    """
    Simulate e-mail delivery.
    Appends to in-memory log and prints to stdout.
    Swap this for a real mail transport (smtplib, SendGrid, AWS SES…) in production.
    """
    entry = {
        "to":      to,
        "subject": subject,
        "body":    body,
        "sent_at": datetime.now().isoformat(),
    }
    _EMAIL_LOG.append(entry)
    print(f"[MOCK EMAIL] ▶ {to!r}  |  {subject!r}")


# ══════════════════════════════════════════════════════════════════════════════
# §4  FastAPI dependencies
# ══════════════════════════════════════════════════════════════════════════════


def get_current_user(
    token: Annotated[str, Depends(_oauth2_scheme)],
    db:    DB,
) -> User:
    """
    Decode the JWT, fetch the user from the database, and verify they are Active.
    Raises HTTP 401 on any failure (invalid token, unknown CPF, inactive account).
    """
    credentials_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        cpf: str | None = payload.get("sub")
        if not cpf:
            raise credentials_exc
    except JWTError:
        raise credentials_exc

    user = (
        db.query(User)
        .filter(User.cpf == cpf, User.status == UserStatus.ACTIVE)
        .first()
    )
    if not user:
        raise credentials_exc
    return user


# Shorthand used in every authenticated endpoint
CurrentUser = Annotated[User, Depends(get_current_user)]


def require_roles(*roles: UserRole):
    """
    Dependency factory for role-based access control.

    Usage:
        current_user: Annotated[User, Depends(require_roles(UserRole.COORDINATOR))]
    """
    def _guard(current_user: CurrentUser) -> User:
        if current_user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Access restricted to: "
                    f"{', '.join(r.value for r in roles)}"
                ),
            )
        return current_user
    return _guard


# ══════════════════════════════════════════════════════════════════════════════
# §5  Pydantic schemas
# ══════════════════════════════════════════════════════════════════════════════

# ── Auth / Users ─────────────────────────────────────────────────────────────


class TokenResponse(BaseModel):
    access_token: str
    token_type:   str = "bearer"


class PasswordRecoveryRequest(BaseModel):
    cpf:   str
    email: EmailStr


class UserCreate(BaseModel):
    name:       str
    birth_date: date
    cpf:        str = Field(
        ...,
        pattern=r"^\d{3}\.\d{3}\.\d{3}-\d{2}$",
        examples=["123.456.789-00"],
        description="Brazilian CPF in format XXX.XXX.XXX-XX",
    )
    email:      EmailStr
    phone:      Optional[str] = None
    role:       UserRole


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id:         int
    name:       str
    birth_date: date
    cpf:        str
    email:      str
    phone:      Optional[str]
    role:       UserRole
    status:     UserStatus


class UserStatusUpdate(BaseModel):
    status: UserStatus


# ── Overtime Lessons ──────────────────────────────────────────────────────────


class OvertimeLessonCreate(BaseModel):
    professor_id:     int
    type:             LessonType
    date:             date
    start_time:       time
    end_time:         time
    student_or_class: str = Field(..., min_length=1, max_length=255)
    description:      Optional[str] = None


class OvertimeLessonOut(BaseModel):
    """
    Serialises an OvertimeLesson ORM object.

    The `total_hours` field is NOT stored in the database; it is computed
    from `start_time` and `end_time` by the `model_validator` below.
    Overnight lessons (end_time < start_time) are handled by adding 1 day.
    """

    model_config = ConfigDict(from_attributes=True)

    id:               int
    professor_id:     int
    type:             LessonType
    date:             date
    start_time:       time
    end_time:         time
    student_or_class: str
    description:      Optional[str]
    status:           LessonStatus
    created_by:       int
    created_at:       datetime
    total_hours:      float = 0.0   # populated by validator below

    @model_validator(mode="after")
    def _compute_total_hours(self) -> "OvertimeLessonOut":
        """
        Business rule: total_hours = (end_time − start_time) in decimal hours.
        Example: 08:00 → 09:30  =  1.5 hours
        """
        start_dt = datetime.combine(self.date, self.start_time)
        end_dt   = datetime.combine(self.date, self.end_time)
        if end_dt <= start_dt:          # overnight lesson crosses midnight
            end_dt += timedelta(days=1)
        self.total_hours = round(
            (end_dt - start_dt).total_seconds() / 3600, 2
        )
        return self


# ── Notifications ─────────────────────────────────────────────────────────────


class NotificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id:         int
    user_id:    int
    message:    str
    is_read:    bool
    created_at: datetime


class MarkReadRequest(BaseModel):
    notification_ids: List[int] = Field(..., min_length=1)


# ══════════════════════════════════════════════════════════════════════════════
# §6  Internal helpers
# ══════════════════════════════════════════════════════════════════════════════


def _push_notification(db: Session, *, user_id: int, message: str) -> None:
    """
    Add an InAppNotification to the session.
    The CALLER is responsible for calling db.commit().
    """
    db.add(InAppNotification(user_id=user_id, message=message))


# ══════════════════════════════════════════════════════════════════════════════
# §7  Router – Auth  (/auth)
# ══════════════════════════════════════════════════════════════════════════════

auth_router = APIRouter(prefix="/auth", tags=["Auth"])


@auth_router.post(
    "/login",
    response_model=TokenResponse,
    summary="Login via CPF + password",
)
def login(
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    db:   DB,
):
    """
    Authenticate using CPF (passed in the `username` OAuth2 field) and password.

    Returns a JWT bearer token valid for `ACCESS_TOKEN_EXPIRE_HOURS` hours.
    The CPF is stored as the `sub` claim inside the token.
    """
    user = db.query(User).filter(User.cpf == form.username).first()
    if not user or not verify_password(form.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid CPF or password",
        )
    if user.status == UserStatus.INACTIVE:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account is inactive. Contact your administrator.",
        )
    return TokenResponse(access_token=create_access_token(user.cpf))


@auth_router.post(
    "/users",
    response_model=UserOut,
    status_code=201,
    summary="Create a new user (auto-generates a random password)",
)
def create_user(
    payload:      UserCreate,
    db:           DB,
    current_user: Annotated[
        User,
        Depends(require_roles(UserRole.COORDINATOR, UserRole.SECRETARY)),
    ],
):
    """
    Register a new user in the system.

    - A secure random password is generated automatically.
    - The credentials are dispatched via mock e-mail.
    - Only **Coordinator** or **Secretary** may invoke this endpoint.
    """
    if db.query(User).filter(User.cpf == payload.cpf).first():
        raise HTTPException(status_code=400, detail="CPF is already registered")
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=400, detail="E-mail is already registered")

    raw_password = generate_random_password()
    new_user     = User(
        name          = payload.name,
        birth_date    = payload.birth_date,
        cpf           = payload.cpf,
        email         = payload.email,
        phone         = payload.phone,
        role          = payload.role,
        status        = UserStatus.ACTIVE,
        password_hash = hash_password(raw_password),
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    _mock_send_email(
        to      = new_user.email,
        subject = "Welcome – Your School Overtime System Credentials",
        body    = (
            f"Hello {new_user.name},\n\n"
            f"Your account has been created successfully.\n\n"
            f"  CPF       : {new_user.cpf}\n"
            f"  Temp. pass: {raw_password}\n\n"
            "Please log in and change your password as soon as possible."
        ),
    )
    return new_user


@auth_router.post(
    "/password-recovery",
    summary="Trigger a mock password-recovery e-mail",
)
def password_recovery(payload: PasswordRecoveryRequest, db: DB):
    """
    Resets the user's password to a new random value if CPF + e-mail match,
    and dispatches it via mock e-mail.

    The response is intentionally vague to prevent user-enumeration attacks.
    """
    VAGUE = {"message": "If the credentials match an account, a recovery e-mail has been sent."}

    user = db.query(User).filter(
        User.cpf   == payload.cpf,
        User.email == payload.email,
    ).first()

    if not user:
        return VAGUE   # don't reveal that the CPF / e-mail doesn't exist

    new_password       = generate_random_password()
    user.password_hash = hash_password(new_password)
    db.commit()

    _mock_send_email(
        to      = user.email,
        subject = "Password Recovery – School Overtime System",
        body    = (
            f"Hello {user.name},\n\n"
            f"Your temporary password is: {new_password}\n\n"
            "Change it immediately after logging in."
        ),
    )
    return VAGUE


@auth_router.patch(
    "/users/{user_id}/status",
    response_model=UserOut,
    summary="Activate or deactivate a user account (Coordinator only)",
)
def update_user_status(
    user_id: int,
    payload: UserStatusUpdate,
    db:      DB,
    _:       Annotated[User, Depends(require_roles(UserRole.COORDINATOR))],
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.status = payload.status
    db.commit()
    db.refresh(user)
    return user


@auth_router.get("/me", response_model=UserOut, summary="Fetch authenticated user's profile")
def get_my_profile(current_user: CurrentUser):
    return current_user


@auth_router.get(
    "/professors",
    response_model=List[UserOut],
    summary="List all active Professors (Secretary / Coordinator only)",
)
def list_professors(
    db: DB,
    _:  Annotated[User, Depends(require_roles(UserRole.SECRETARY, UserRole.COORDINATOR))],
):
    """Useful for Secretary / Coordinator dropdowns when creating overtime lessons."""
    return (
        db.query(User)
        .filter(User.role == UserRole.PROFESSOR, User.status == UserStatus.ACTIVE)
        .order_by(User.name)
        .all()
    )


# ══════════════════════════════════════════════════════════════════════════════
# §8  Router – Overtime Lessons  (/overtime)
# ══════════════════════════════════════════════════════════════════════════════

overtime_router = APIRouter(prefix="/overtime", tags=["Overtime Lessons"])


@overtime_router.post(
    "/",
    response_model=OvertimeLessonOut,
    status_code=201,
    summary="Create an overtime lesson",
)
def create_overtime_lesson(
    payload:      OvertimeLessonCreate,
    db:           DB,
    current_user: Annotated[
        User,
        Depends(require_roles(UserRole.SECRETARY, UserRole.COORDINATOR)),
    ],
):
    """
    Register an overtime lesson for a Professor.

    Rules enforced here
    -------------------
    - `end_time` must be strictly after `start_time`.
    - `professor_id` must reference an **Active** Professor.
    - An in-app notification is pushed to the Professor upon creation.
    - `total_hours` is auto-computed in the response (not persisted).
    """
    # Validate professor reference
    professor = db.query(User).filter(
        User.id     == payload.professor_id,
        User.role   == UserRole.PROFESSOR,
        User.status == UserStatus.ACTIVE,
    ).first()
    if not professor:
        raise HTTPException(
            status_code=404,
            detail="Active Professor not found for the given professor_id",
        )

    # Validate time window and school operating hours
    if payload.start_time < SCHOOL_OPEN_TIME or payload.end_time > SCHOOL_CLOSE_TIME:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"Horário inválido. As aulas extras devem ser agendadas dentro do "
                f"período de funcionamento da escola ({SCHOOL_OPEN_TIME.strftime('%H:%M')} "
                f"às {SCHOOL_CLOSE_TIME.strftime('%H:%M')})."
            ),
        )
    start_dt = datetime.combine(payload.date, payload.start_time)
    end_dt   = datetime.combine(payload.date, payload.end_time)
    if end_dt <= start_dt:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="O horário de término deve ser estritamente após o horário de início.",
        )
    
    lesson = OvertimeLesson(
        professor_id     = payload.professor_id,
        type             = payload.type,
        date             = payload.date,
        start_time       = payload.start_time,
        end_time         = payload.end_time,
        student_or_class = payload.student_or_class,
        description      = payload.description,
        status           = LessonStatus.ACTIVE,
        created_by       = current_user.id,
    )
    db.add(lesson)
    db.flush()   # populate lesson.id before referencing it in the notification

    _push_notification(
        db,
        user_id = professor.id,
        message = (
            f"A new {lesson.type.value} overtime lesson has been assigned to you "
            f"on {lesson.date} from {lesson.start_time} to {lesson.end_time}."
        ),
    )
    db.commit()
    db.refresh(lesson)
    return OvertimeLessonOut.model_validate(lesson)


@overtime_router.get(
    "/",
    response_model=List[OvertimeLessonOut],
    summary="List overtime lessons",
)
def list_overtime_lessons(
    db:            DB,
    current_user:  CurrentUser,
    professor_id:  Optional[int]          = None,
    lesson_status: Optional[LessonStatus] = None,
):
    """
    List overtime lessons with optional filters.

    Role behaviour
    --------------
    - **Professor** : sees only their own lessons (professor_id filter is forced).
    - **Secretary / Coordinator** : may pass `professor_id` and/or `lesson_status`.
    """
    q = db.query(OvertimeLesson)

    if current_user.role == UserRole.PROFESSOR:
        q = q.filter(OvertimeLesson.professor_id == current_user.id)
    elif professor_id is not None:
        q = q.filter(OvertimeLesson.professor_id == professor_id)

    if lesson_status is not None:
        q = q.filter(OvertimeLesson.status == lesson_status)

    lessons = (
        q.order_by(OvertimeLesson.date.desc(), OvertimeLesson.start_time.asc())
        .all()
    )
    return [OvertimeLessonOut.model_validate(lesson) for lesson in lessons]


@overtime_router.get(
    "/{lesson_id}",
    response_model=OvertimeLessonOut,
    summary="Retrieve a single overtime lesson",
)
def get_overtime_lesson(lesson_id: int, db: DB, current_user: CurrentUser):
    """
    Fetch a lesson by its ID.
    Professors may only access lessons where they are the assigned professor.
    """
    lesson = db.query(OvertimeLesson).filter(OvertimeLesson.id == lesson_id).first()
    if not lesson:
        raise HTTPException(status_code=404, detail="Lesson not found")
    if (
        current_user.role == UserRole.PROFESSOR
        and lesson.professor_id != current_user.id
    ):
        raise HTTPException(status_code=403, detail="Access denied")
    return OvertimeLessonOut.model_validate(lesson)


@overtime_router.patch(
    "/{lesson_id}/cancel",
    response_model=OvertimeLessonOut,
    summary="Soft-cancel an overtime lesson",
)
def cancel_overtime_lesson(
    lesson_id:    int,
    db:           DB,
    current_user: Annotated[
        User,
        Depends(require_roles(UserRole.SECRETARY, UserRole.COORDINATOR)),
    ],
):
    """
    Soft-cancel a lesson (status → **Canceled**).  Records are **never deleted**.

    Business Rules
    --------------
    - **Secretary** : cancellation is only permitted when the current UTC time
      is at least `CANCEL_CUTOFF_HOURS` (2 h) **before** `lesson.start_time`.
      Attempting to cancel within the cutoff window returns HTTP 422.
    - **Coordinator** : may cancel at any time without the time restriction.
    - Already-canceled lessons return HTTP 409 Conflict.
    - An in-app notification is pushed to the Professor on successful cancellation.

    Note: All timestamps are treated as naive UTC, consistent with how
    SQLAlchemy stores `DateTime` columns without timezone info.
    """
    lesson = db.query(OvertimeLesson).filter(OvertimeLesson.id == lesson_id).first()
    if not lesson:
        raise HTTPException(status_code=404, detail="Lesson not found")
    if lesson.status == LessonStatus.CANCELED:
        raise HTTPException(status_code=409, detail="Lesson is already canceled")

    lesson_start_dt: datetime = datetime.combine(lesson.date, lesson.start_time)
    now:             datetime = datetime.now()
    
    # ── Enforce 2-hour rule for Secretaries ─────────────────────────────────
    if current_user.role == UserRole.SECRETARY:
        cutoff = lesson_start_dt - timedelta(hours=CANCEL_CUTOFF_HOURS)
        if now >= cutoff:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    f"Cancellation denied: a Secretary must cancel at least "
                    f"{CANCEL_CUTOFF_HOURS} hour(s) before the lesson starts. "
                    f"Lesson start (UTC): {lesson_start_dt.isoformat()}. "
                    f"Cancellation deadline (UTC): {cutoff.isoformat()}."
                ),
            )

    lesson.status = LessonStatus.CANCELED

    _push_notification(
        db,
        user_id = lesson.professor_id,
        message = (
            f"Your {lesson.type.value} lesson on {lesson.date} at "
            f"{lesson.start_time} has been canceled."
        ),
    )
    db.commit()
    db.refresh(lesson)
    return OvertimeLessonOut.model_validate(lesson)


# ══════════════════════════════════════════════════════════════════════════════
# §9  Router – In-App Notifications  (/notifications)
# ══════════════════════════════════════════════════════════════════════════════

notifications_router = APIRouter(prefix="/notifications", tags=["Notifications"])


@notifications_router.get(
    "/professor/{professor_id}/unread",
    response_model=List[NotificationOut],
    summary="Fetch unread notifications for a specific Professor",
)
def get_unread_notifications_for_professor(
    professor_id: int,
    db:           DB,
    current_user: CurrentUser,
):
    """
    Returns all unread notifications for the specified professor, newest first.

    Access rules
    ------------
    - **Professor** : may only query their **own** notifications.
    - **Secretary / Coordinator** : may query any professor's notifications.
    """
    if current_user.role == UserRole.PROFESSOR and current_user.id != professor_id:
        raise HTTPException(
            status_code=403,
            detail="Professors may only access their own notifications",
        )

    return (
        db.query(InAppNotification)
        .filter(
            InAppNotification.user_id == professor_id,
            InAppNotification.is_read.is_(False),
        )
        .order_by(InAppNotification.created_at.desc())
        .all()
    )


@notifications_router.get(
    "/me",
    response_model=List[NotificationOut],
    summary="Fetch the authenticated user's notifications",
)
def get_my_notifications(
    db:           DB,
    current_user: CurrentUser,
    unread_only:  bool = False,
):
    """
    Retrieve the authenticated user's notifications.
    Pass `?unread_only=true` to return only messages that have not been read.
    """
    q = db.query(InAppNotification).filter(
        InAppNotification.user_id == current_user.id
    )
    if unread_only:
        q = q.filter(InAppNotification.is_read.is_(False))

    return q.order_by(InAppNotification.created_at.desc()).all()


@notifications_router.patch(
    "/mark-read",
    summary="Mark one or more notifications as read",
)
def mark_notifications_as_read(
    payload:      MarkReadRequest,
    db:           DB,
    current_user: CurrentUser,
):
    """
    Bulk-mark notifications as `is_read = True`.
    Users may only update notifications that belong to them.
    Returns the count of updated records.
    """
    rows = (
        db.query(InAppNotification)
        .filter(
            InAppNotification.id.in_(payload.notification_ids),
            InAppNotification.user_id == current_user.id,
        )
        .all()
    )
    if not rows:
        raise HTTPException(
            status_code=404,
            detail="No matching notifications found for the current user",
        )

    for n in rows:
        n.is_read = True
    db.commit()
    return {"updated": len(rows)}


# ══════════════════════════════════════════════════════════════════════════════
# §10  Application factory
# ══════════════════════════════════════════════════════════════════════════════


@asynccontextmanager
async def _lifespan(application: FastAPI):
    """
    Lifespan event handler for application startup and teardown.
    Garante a criação das tabelas e injeta o Dono do Sistema se o banco estiver vazio.
    """
    # 1. Cria as tabelas no banco de dados se não existirem
    Base.metadata.create_all(bind=engine)
    # 2. Abre uma sessão rápida para verificar e criar o usuário administrador (Dono)
    db: Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)()
    try:
        from models import User, UserRole, UserStatus
        admin_exists = db.query(User).filter(User.role == UserRole.COORDINATOR).first()
        if not admin_exists:
            print("[SEED] Nenhum coordenador encontrado. Criando usuário do Dono...")
            meu_cpf = "123.456.789-09"        
            minha_senha = "S3nh@m3str@ç"  
            senha_criptografada = hash_password(minha_senha)
            dono_user = User(
                name           = "Samuel Campos Salema",
                cpf            = meu_cpf,
                birth_date     = date(2005, 9, 30), # Ano, Mês, Dia de nascimento
                email          = "samuelcamposprof@gmail.com",
                phone          = "31998093537",
                # CORREÇÃO 2: O nome correto do atributo do modelo é password_hash
                password_hash  = senha_criptografada,
                role           = UserRole.COORDINATOR, # Define como Dono/Coordenador
                status         = UserStatus.ACTIVE
            )
            db.add(dono_user)
            db.commit()
            print(f"[SEED] Usuário Dono criado com sucesso! CPF: {meu_cpf}")
    except Exception as e:
        print(f"[SEED] Erro ao criar usuário padrão: {e}")
        db.rollback()
    finally:
        db.close()
    yield
    # Optional teardown logic goes here (e.g. close connection pools)

def create_app() -> FastAPI:
    application = FastAPI(
        title       = "School Overtime Management System",
        description = (
            "REST API for managing professor overtime lessons, "
            "user accounts, and in-app notifications."
        ),
        version     = "1.0.0",
        lifespan    = _lifespan,
    )

    # ── CORS ──────────────────────────────────────────────────────────────────
    application.add_middleware(
        CORSMiddleware,
        allow_origins     = ["*"],   # tighten to specific origins in production
        allow_credentials = True,
        allow_methods     = ["*"],
        allow_headers     = ["*"],
    )

    # ── Routers ───────────────────────────────────────────────────────────────
    application.include_router(auth_router)
    application.include_router(overtime_router)
    application.include_router(notifications_router)

    # ── Health check ──────────────────────────────────────────────────────────
    @application.get("/health", tags=["Health"], summary="Liveness probe")
    def health_check():
        return {"status": "ok", "timestamp": datetime.now().isoformat()}

    return application


# ── Entry point ───────────────────────────────────────────────────────────────
app = create_app()
