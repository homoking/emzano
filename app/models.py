from datetime import datetime
from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    ForeignKey,
    Text,
    Date,  
)
from sqlalchemy.orm import relationship

from .db import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    first_name = Column(String(100), nullable=True)
    last_name = Column(String(100), nullable=True)
    email = Column(String(255), nullable=True, unique=True, index=True)
    phone = Column(String(20), nullable=False, unique=True, index=True)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


    signature_path_enc = Column(String(512), nullable=True)
    signature_sha256 = Column(String(64), nullable=True)
    signature_mime = Column(String(50), nullable=True)

    contracts = relationship("Contract", back_populates="owner")


class Contract(Base):
    __tablename__ = "contracts"

    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    title = Column(String(255), nullable=False)
    category = Column(String(100), nullable=False)
    file_path = Column(String(512), nullable=False)
    file_sha256 = Column(String(64), nullable=False)
    status = Column(String(50), nullable=False, default="uploaded")
    tracking_code = Column(String(32), nullable=False, unique=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    owner = relationship("User", back_populates="contracts")
    parties = relationship("ContractParty", back_populates="contract", cascade="all, delete-orphan")
    signatures = relationship("Signature", back_populates="contract", cascade="all, delete-orphan")
    notifications = relationship("Notification", back_populates="contract", cascade="all, delete-orphan")

    @property
    def owner_name(self) -> str:
        """
        برای استفاده در لیست قراردادها (فرانت از contract.owner_name استفاده می‌کند).
        """
        owner = self.owner
        if not owner:
            return ""

        # اگر اسم دارد، اولویت با اسم است
        first = getattr(owner, "first_name", None)
        last = getattr(owner, "last_name", None)
        if first or last:
            return f"{first or ''} {last or ''}".strip()

        # در غیر این صورت، از موبایل یا ایمیل استفاده کن
        if getattr(owner, "phone", None):
            return owner.phone
        if getattr(owner, "email", None):
            return owner.email

        return ""



class ContractParty(Base):
    __tablename__ = "contract_parties"

    id = Column(Integer, primary_key=True, index=True)
    contract_id = Column(Integer, ForeignKey("contracts.id", ondelete="CASCADE"), nullable=False)
    first_name = Column(String(100), nullable=False)
    last_name = Column(String(100), nullable=False)
    email = Column(String(255), nullable=True)
    phone = Column(String(20), nullable=False)
    father_name = Column(String(100), nullable=True)
    national_id = Column(String(10), nullable=True)
    birth_date = Column(String(20), nullable=True)
    ip_address = Column(String(45), nullable=True)
    signed_at = Column(DateTime, nullable=True)
    status = Column(String(50), nullable=True) 
    identity_verified_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    contract = relationship("Contract", back_populates="parties")
    signatures = relationship("Signature", back_populates="party")


class Signature(Base):
    __tablename__ = "signatures"

    id = Column(Integer, primary_key=True, index=True)
    contract_id = Column(Integer, ForeignKey("contracts.id", ondelete="CASCADE"), nullable=False)
    party_id = Column(Integer, ForeignKey("contract_parties.id", ondelete="CASCADE"), nullable=False)
    path_enc = Column(String(512), nullable=False)
    image_sha256 = Column(String(64), nullable=False)
    mime = Column(String(50), nullable=False)
    size = Column(Integer, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    contract = relationship("Contract", back_populates="signatures")
    party = relationship("ContractParty", back_populates="signatures")


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, index=True)
    contract_id = Column(Integer, ForeignKey("contracts.id", ondelete="CASCADE"), nullable=True)
    party_id = Column(Integer, ForeignKey("contract_parties.id", ondelete="SET NULL"), nullable=True)
    channel = Column(String(50), nullable=False)
    to_value = Column(String(255), nullable=False)
    template = Column(String(100), nullable=False)
    payload_json = Column(Text, nullable=True)
    sent_at = Column(DateTime, nullable=True)

    contract = relationship("Contract", back_populates="notifications")
    party = relationship("ContractParty")
