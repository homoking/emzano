from datetime import datetime, date
from typing import List, Optional, Dict, Any

from pydantic import BaseModel, EmailStr, Field, ConfigDict, field_validator


PHONE_REGEX = r"^09\d{9}$"


# ---------- Auth ----------

class SignupIn(BaseModel):
    first_name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    last_name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    email: Optional[EmailStr] = Field(default=None, example="user@example.com")
    phone: str = Field(pattern=PHONE_REGEX, example="09123456789")
    password: str = Field(min_length=8, example="strongPass123")



class LoginIn(BaseModel):
    email: Optional[EmailStr] = Field(default=None, example="user@example.com")
    phone: Optional[str] = Field(default=None, pattern=PHONE_REGEX, example="09123456789")
    password: str = Field(min_length=8, example="strongPass123")

    @field_validator("email", "phone")
    @classmethod
    def at_least_one(cls, v, info):
        # چک نهایی در endpoint انجام می‌شود؛ اینجا فقط placeholder است
        return v


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class MeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: Optional[EmailStr] = None
    phone: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    created_at: datetime


class PasswordChangeIn(BaseModel):
    old_password: str = Field(min_length=8)
    new_password: str = Field(min_length=8)


class MeUpdateIn(BaseModel):
    first_name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    last_name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    email: Optional[EmailStr] = None
    phone: Optional[str] = Field(default=None, pattern=PHONE_REGEX)


# ---------- Contracts ----------

class ContractCreateIn(BaseModel):
    title: str = Field(min_length=1, max_length=255, example="قرارداد طراحی سایت")
    category: str = Field(min_length=1, max_length=100, example="خدمات")


class ContractOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    category: str
    status: str
    tracking_code: str
    file_sha256: str
    created_at: datetime
    owner_id: int
    owner_name: Optional[str] = None


class InvitedContractOut(BaseModel):
    """
    قراردادهایی که کاربر به عنوان طرف (نه لزوماً صاحب) در آنها حضور دارد.
    """
    id: int              # همان contract.id
    party_id: int        # کدام سطر ContractParty برای این کاربر
    title: str
    category: str
    tracking_code: Optional[str] = None
    owner_name: Optional[str] = None
    status: str
    created_at: datetime
    my_identity_verified: bool
    my_signed: bool




class ContractListItemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    category: str
    tracking_code: str
    status: str
    created_at: datetime
    owner_name: Optional[str] = None


# ---------- Parties ----------

class PartyIn(BaseModel):
    first_name: str = Field(min_length=1, max_length=100)
    last_name: str = Field(min_length=1, max_length=100)
    email: Optional[EmailStr] = None
    phone: str = Field(pattern=PHONE_REGEX, example="09123456789")


class PartiesIn(BaseModel):
    parties: List[PartyIn]

    @field_validator("parties")
    @classmethod
    def max_ten(cls, v: List[PartyIn]):
        if len(v) == 0:
            raise ValueError("حداقل یک طرف قرارداد لازم است.")
        if len(v) > 10:
            raise ValueError("حداکثر ۱۰ طرف قرارداد مجاز است.")
        return v


class PartyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    first_name: str
    last_name: str
    email: Optional[EmailStr] = None
    phone: str
    identity_verified_at: Optional[datetime] = None
    created_at: datetime


# ---------- Identity ----------

class IdentityCheckIn(BaseModel):
    first_name: str
    last_name: str
    father_name: str
    national_id: str = Field(min_length=10, max_length=10, example="1234567891")
    birth_date: str
    phone: str = Field(pattern=PHONE_REGEX)
    country_code: str = Field(min_length=2, max_length=3, example="IR")


class IdentityStatusItemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    first_name: str
    last_name: str
    email: Optional[EmailStr] = None
    phone: str
    national_id: Optional[str] = None
    father_name: Optional[str] = None
    birth_date: Optional[str] = None
    ip_address: Optional[str] = None
    identity_verified_at: Optional[datetime] = None
    signed_at: Optional[datetime] = None
    status: Optional[str] = None


class IdentityStatusOut(BaseModel):
    contract_id: int
    parties: List[IdentityStatusItemOut]


# ---------- Signatures ----------

class SignatureOut(BaseModel):
    signature_id: int
    image_sha256: str
    mime: str
    size: int


# ---------- Notifications ----------

class SmsIn(BaseModel):
    to: str = Field(pattern=PHONE_REGEX, example="09123456789")
    template: str = Field(example="contract_invite")
    meta: Optional[Dict[str, Any]] = None
