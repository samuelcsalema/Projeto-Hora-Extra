"""
models.py – Database models for the School Overtime Management System
=====================================================================
Tables
------
  users                  – Professors, Secretaries, Coordinators
  overtime_lessons       – Overtime lesson records (never deleted, only canceled)
  in_app_notifications   – User-targeted in-app messages

Enumerations
------------
  UserRole      : Professor | Secretary | Coordinator
  UserStatus    : Active | Inactive
  LessonType    : Substitution | VIP | Support
  LessonStatus  : Active | Canceled
"""

from __future__ import annotations

import enum
from datetime import date, datetime, time

from sqlalchemy import (
    Boolean,
    Column,
    Date,
    DateTime,
    Enum as SAEnum,
    ForeignKey,
    Integer,
    String,
    Text,
    Time,
)
from sqlalchemy.orm import DeclarativeBase, relationship


# ──────────────────────────────────────────────────────────────────────────────
# Declarative base
# ──────────────────────────────────────────────────────────────────────────────


class Base(DeclarativeBase):
    """Shared declarative base for all ORM models."""


# ──────────────────────────────────────────────────────────────────────────────
# Python Enumerations  (str mixin → JSON-serialisable automatically)
# ──────────────────────────────────────────────────────────────────────────────


class UserRole(str, enum.Enum):
    PROFESSOR   = "Professor"
    SECRETARY   = "Secretary"
    COORDINATOR = "Coordinator"


class UserStatus(str, enum.Enum):
    ACTIVE   = "Active"
    INACTIVE = "Inactive"


class LessonType(str, enum.Enum):
    SUBSTITUTION = "Substitution"
    VIP          = "VIP"
    SUPPORT      = "Support"


class LessonStatus(str, enum.Enum):
    ACTIVE   = "Active"
    CANCELED = "Canceled"


# ──────────────────────────────────────────────────────────────────────────────
# Model: users
# ──────────────────────────────────────────────────────────────────────────────


class User(Base):
    """
    Represents every system user regardless of role.

    CPF format expected: XXX.XXX.XXX-XX  (enforced at schema / application layer)
    password_hash        : bcrypt hash – raw passwords are never stored
    """

    __tablename__ = "users"

    id            = Column(Integer, primary_key=True, autoincrement=True, index=True)
    name          = Column(String(255), nullable=False)
    birth_date    = Column(Date, nullable=False)
    cpf           = Column(String(14), unique=True, nullable=False, index=True)
    email         = Column(String(255), unique=True, nullable=False)
    phone         = Column(String(20), nullable=True)
    role          = Column(SAEnum(UserRole, name="user_role"), nullable=False)
    status        = Column(
        SAEnum(UserStatus, name="user_status"),
        nullable=False,
        default=UserStatus.ACTIVE,
    )
    password_hash = Column(String(255), nullable=False)

    # ── Relationships ──────────────────────────────────────────────────────────

    # Overtime lessons WHERE this user IS the professor
    overtime_lessons: list["OvertimeLesson"] = relationship(
        "OvertimeLesson",
        foreign_keys="[OvertimeLesson.professor_id]",
        back_populates="professor",
        lazy="dynamic",
    )

    # Overtime lessons CREATED BY this user (Secretary / Coordinator)
    created_lessons: list["OvertimeLesson"] = relationship(
        "OvertimeLesson",
        foreign_keys="[OvertimeLesson.created_by]",
        back_populates="creator",
        lazy="dynamic",
    )

    # In-app notifications directed at this user
    notifications: list["InAppNotification"] = relationship(
        "InAppNotification",
        back_populates="user",
        lazy="dynamic",
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<User id={self.id} name={self.name!r} role={self.role.value}>"


# ──────────────────────────────────────────────────────────────────────────────
# Model: overtime_lessons
# ──────────────────────────────────────────────────────────────────────────────


class OvertimeLesson(Base):
    """
    Records every overtime lesson assigned to a Professor.

    Business invariants (enforced at the service layer):
    - end_time  >  start_time  (same-day constraint; overnight lessons allowed via
      application logic by adding 1 day when end < start)
    - status transitions: Active → Canceled  (NEVER deleted from the database)
    - total_hours is a computed value derived from start_time / end_time –
      it is NOT persisted; the computation lives in the response schema.
    """

    __tablename__ = "overtime_lessons"

    id               = Column(Integer, primary_key=True, autoincrement=True, index=True)
    professor_id     = Column(Integer, ForeignKey("users.id"), nullable=False)
    type             = Column(SAEnum(LessonType, name="lesson_type"), nullable=False)
    date             = Column(Date, nullable=False)
    start_time       = Column(Time, nullable=False)
    end_time         = Column(Time, nullable=False)
    student_or_class = Column(String(255), nullable=False)
    description      = Column(Text, nullable=True)
    status           = Column(
        SAEnum(LessonStatus, name="lesson_status"),
        nullable=False,
        default=LessonStatus.ACTIVE,
    )
    created_by  = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at  = Column(DateTime, nullable=False, default=datetime.utcnow)

    # ── Relationships ──────────────────────────────────────────────────────────

    professor: "User" = relationship(
        "User",
        foreign_keys=[professor_id],
        back_populates="overtime_lessons",
    )

    creator: "User" = relationship(
        "User",
        foreign_keys=[created_by],
        back_populates="created_lessons",
    )

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"<OvertimeLesson id={self.id} professor_id={self.professor_id} "
            f"date={self.date} status={self.status.value}>"
        )


# ──────────────────────────────────────────────────────────────────────────────
# Model: in_app_notifications
# ──────────────────────────────────────────────────────────────────────────────


class InAppNotification(Base):
    """
    In-application notifications targeted at individual users.

    Notifications are created automatically by the service layer when:
    - A new overtime lesson is assigned to a professor
    - An overtime lesson is canceled
    """

    __tablename__ = "in_app_notifications"

    id         = Column(Integer, primary_key=True, autoincrement=True, index=True)
    user_id    = Column(Integer, ForeignKey("users.id"), nullable=False)
    message    = Column(Text, nullable=False)
    is_read    = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)

    # ── Relationship ───────────────────────────────────────────────────────────

    user: "User" = relationship("User", back_populates="notifications")

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"<InAppNotification id={self.id} user_id={self.user_id} "
            f"is_read={self.is_read}>"
        )


# ──────────────────────────────────────────────────────────────────────────────
# Public API of this module
# ──────────────────────────────────────────────────────────────────────────────

__all__ = [
    "Base",
    "User",
    "OvertimeLesson",
    "InAppNotification",
    # Enums
    "UserRole",
    "UserStatus",
    "LessonType",
    "LessonStatus",
]
