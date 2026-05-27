import json
import os
import random
import string
from datetime import datetime, date
from pathlib import Path
from typing import Tuple, Optional

from fastapi import HTTPException, status, UploadFile
from sqlalchemy.orm import Session

from .config import get_settings
from .security import sha256_hex
from . import models

from cryptography.fernet import Fernet


settings = get_settings()

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
CONTRACTS_DIR = DATA_DIR / "contracts"
SIGNATURES_DIR = DATA_DIR / "signatures"
TMP_DIR = DATA_DIR / "tmp"

for d in (CONTRACTS_DIR, SIGNATURES_DIR, TMP_DIR):
    d.mkdir(parents=True, exist_ok=True)


def _read_all(file: UploadFile) -> bytes:
    file.file.seek(0)
    data = file.file.read()
    file.file.seek(0)
    return data


def store_pdf(file: UploadFile) -> Tuple[str, str]:
    if file.content_type not in settings.ALLOWED_CONTRACT_MIME:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="فقط فایل PDF مجاز است.",
        )

    data = _read_all(file)
    size = len(data)
    if size > settings.MAX_UPLOAD_MB * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"حداکثر حجم فایل {settings.MAX_UPLOAD_MB} مگابایت است.",
        )

    sha = sha256_hex(data)
    filename = f"{datetime.utcnow().timestamp()}_{random.randint(1000,9999)}.pdf"
    path = CONTRACTS_DIR / filename
    with open(path, "wb") as f:
        f.write(data)

    return str(path), sha


def store_signature(file: UploadFile, fernet: Fernet) -> Tuple[str, str, str, int]:
    if file.content_type not in ("image/png", "image/jpeg"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="امضای دیجیتال فقط باید PNG یا JPEG باشد.",
        )

    raw = _read_all(file)
    size = len(raw)
    if size > settings.MAX_UPLOAD_MB * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"حداکثر حجم تصویر امضا {settings.MAX_UPLOAD_MB} مگابایت است.",
        )

    h = sha256_hex(raw)
    enc = fernet.encrypt(raw)

    filename = f"{datetime.utcnow().timestamp()}_{random.randint(1000,9999)}.bin"
    path = SIGNATURES_DIR / filename
    with open(path, "wb") as f:
        f.write(enc)

    return str(path), h, file.content_type, size


def generate_tracking_code(length: int = 10) -> str:
    # base36
    alphabet = string.digits + string.ascii_uppercase
    num = random.getrandbits(60)
    chars = []
    while num:
        num, rem = divmod(num, 36)
        chars.append(alphabet[rem])
    code = "".join(reversed(chars)) or "0"
    return code[:length].upper()


def is_valid_iran_national_id(code: str) -> bool:
    if not code.isdigit() or len(code) != 10:
        return False
    if code in {c * 10 for c in "0123456789"}:
        return False

    digits = [int(c) for c in code]
    checksum = digits[-1]
    s = sum(digits[i] * (10 - i) for i in range(9))
    r = s % 11
    if r < 2:
        return checksum == r
    else:
        return checksum == (11 - r)


def apply_contract_filters(
    query,
    search: Optional[str],
    status: Optional[str],
    date_from: Optional[date],
    date_to: Optional[date],
):
    from sqlalchemy import or_, and_

    if search:
        like = f"%{search}%"
        query = query.filter(
            or_(
                models.Contract.title.ilike(like),
                models.Contract.category.ilike(like),
                models.Contract.tracking_code.ilike(like),
            )
        )

    if status:
        query = query.filter(models.Contract.status == status)

    if date_from:
        query = query.filter(models.Contract.created_at >= datetime.combine(date_from, datetime.min.time()))

    if date_to:
        query = query.filter(models.Contract.created_at <= datetime.combine(date_to, datetime.max.time()))

    return query


def finalize_receipt_path(contract_id: int) -> str:
    fname = f"{contract_id}-receipt.json"
    return str(CONTRACTS_DIR / fname)


def build_receipt(contract: models.Contract, signatures: list[models.Signature]) -> dict:
    return {
        "contract_id": contract.id,
        "tracking_code": contract.tracking_code,
        "document_sha256": contract.file_sha256,
        "signatures_sha256": [s.image_sha256 for s in signatures],
        "party_ids": [p.id for p in contract.parties],
        "finalized_at": datetime.utcnow().isoformat() + "Z",
        "note": "local student project; visual stamping omitted",
    }


def save_receipt_json(receipt: dict, path: str):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(receipt, f, ensure_ascii=False, indent=2)
