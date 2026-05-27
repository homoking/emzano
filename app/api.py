from datetime import date, datetime
import json
from typing import Annotated, Optional, List

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    status,
    UploadFile,
    File,
    Form,
    Query,
    Response,
    Request,  
)
import os
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import or_ , func
from sqlalchemy.orm import Session


from .db import SessionLocal
from .config import get_settings
from . import models, schemas, services
from .security import (
    get_password_hash,
    verify_password,
    create_access_token,
    decode_access_token,
    get_fernet,
)

router = APIRouter()
settings = get_settings()
http_bearer = HTTPBearer(auto_error=False)


# ---------- DB dependency ----------
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


DBDep = Annotated[Session, Depends(get_db)]

def compute_effective_status(contract: models.Contract) -> str:
    """
    اگر همه‌ی طرف‌های این قرارداد حداقل یک امضا داشته باشند،
    وضعیت را 'signed_by_all' برمی‌گرداند، وگرنه همان status فعلی را.
    """
    base_status = contract.status

    # اگر طرفی ثبت نشده، دست نزن
    parties = contract.parties or []
    if not parties:
        return base_status

    # همهٔ party_idهایی که امضا دارند
    signed_party_ids = {sig.party_id for sig in (contract.signatures or [])}

    # اگر همهٔ طرف‌ها توی این مجموعه باشند → همه امضا کرده‌اند
    all_signed = all(p.id in signed_party_ids for p in parties)

    if all_signed and signed_party_ids:
        return "signed_by_all"

    return base_status

# ---------- Auth dependency ----------
def auth_required(
    db: DBDep,
    credentials: Annotated[Optional[HTTPAuthorizationCredentials], Depends(http_bearer)],
) -> models.User:
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="توکن ارسال نشده است.")
    token = credentials.credentials
    try:
        payload = decode_access_token(token)
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="توکن نامعتبر است.")

    sub = payload.get("sub")
    try:
        user_id = int(sub)
    except (TypeError, ValueError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="توکن نامعتبر است.")

    user = db.get(models.User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="کاربر یافت نشد.")
    return user




CurrentUser = Annotated[models.User, Depends(auth_required)]


# ---------- Auth endpoints ----------
@router.post("/auth/signup", response_model=schemas.TokenOut, tags=["auth"])
def signup(payload: schemas.SignupIn, db: DBDep):
    conditions = [models.User.phone == payload.phone]
    if payload.email:
        conditions.append(models.User.email == payload.email)

    existing = (
        db.query(models.User)
        .filter(or_(*conditions))
        .first()
    )
    if existing:
        raise HTTPException(status_code=400, detail="کاربری با این ایمیل/موبایل وجود دارد.")

    user = models.User(
        email=payload.email,
        phone=payload.phone,
        first_name=payload.first_name,
        last_name=payload.last_name,
        password_hash=get_password_hash(payload.password),
    )

    
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_access_token(user.id)
    return schemas.TokenOut(access_token=token)


@router.post("/auth/login", response_model=schemas.TokenOut, tags=["auth"])
def login(payload: schemas.LoginIn, db: DBDep):
    if not payload.email and not payload.phone:
        raise HTTPException(status_code=400, detail="ایمیل یا موبایل الزامی است.")

    query = db.query(models.User)
    if payload.email:
        query = query.filter(models.User.email == payload.email)
    if payload.phone:
        query = query.filter(models.User.phone == payload.phone)

    user = query.first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="اطلاعات ورود نامعتبر است.")

    token = create_access_token(user.id)
    return schemas.TokenOut(access_token=token)


@router.get("/me", response_model=schemas.MeOut, tags=["auth"])
def get_me(current_user: CurrentUser):
    return current_user

@router.put("/me", response_model=schemas.MeOut, tags=["auth"])
def update_me(payload: schemas.MeUpdateIn, current_user: CurrentUser, db: DBDep):
    # اگر ایمیل جدید آمده، چک کن یکتا باشد
    if payload.email is not None and payload.email != current_user.email:
        exists = (
            db.query(models.User)
            .filter(models.User.email == payload.email, models.User.id != current_user.id)
            .first()
        )
        if exists:
            raise HTTPException(status_code=400, detail="ایمیل وارد شده قبلاً استفاده شده است.")

        current_user.email = payload.email

    # اگر موبایل جدید آمده، چک کن یکتا باشد (اگر می‌خواهی اجازه تغییر موبایل بدهی)
    if payload.phone is not None and payload.phone != current_user.phone:
        exists = (
            db.query(models.User)
            .filter(models.User.phone == payload.phone, models.User.id != current_user.id)
            .first()
        )
        if exists:
            raise HTTPException(status_code=400, detail="شماره موبایل وارد شده قبلاً استفاده شده است.")
        current_user.phone = payload.phone

    # نام و نام‌خانوادگی، اگر مقدار جدید آمده
    if payload.first_name is not None:
        current_user.first_name = payload.first_name

    if payload.last_name is not None:
        current_user.last_name = payload.last_name

    db.add(current_user)
    db.commit()
    db.refresh(current_user)

    return current_user


@router.put("/me/password", tags=["auth"])
def change_password(payload: schemas.PasswordChangeIn, current_user: CurrentUser, db: DBDep):
    if not verify_password(payload.old_password, current_user.password_hash):
        raise HTTPException(status_code=400, detail="رمز فعلی اشتباه است.")

    current_user.password_hash = get_password_hash(payload.new_password)
    db.add(current_user)
    db.commit()
    return {"detail": "رمز عبور تغییر کرد."}


@router.get("/me/signature", tags=["auth"])
def get_my_signature(current_user: CurrentUser):
    if not current_user.signature_path_enc or not current_user.signature_mime:
        raise HTTPException(status_code=404, detail="امضای پروفایل ثبت نشده است.")

    fernet = get_fernet()

    try:
        with open(current_user.signature_path_enc, "rb") as f:
            enc = f.read()
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="فایل امضا پیدا نشد.")

    try:
        raw = fernet.decrypt(enc)
    except Exception:
        raise HTTPException(status_code=500, detail="خطا در خواندن امضا.")

    return Response(content=raw, media_type=current_user.signature_mime)


@router.post("/me/signature", tags=["auth"])
def upload_my_signature(
    current_user: CurrentUser,
    db: DBDep,
    image: UploadFile = File(...),
):
    fernet = get_fernet()
    path_enc, sha, mime, size = services.store_signature(image, fernet)

    current_user.signature_path_enc = path_enc
    current_user.signature_sha256 = sha
    current_user.signature_mime = mime
    db.add(current_user)
    db.commit()
    return {"detail": "امضای پروفایل ذخیره شد."}


# ---------- Contracts ----------
@router.post("/contracts", tags=["contracts"])
def create_contract(
    current_user: CurrentUser,
    db: DBDep,
    file: UploadFile = File(...),
    title: str = Form(...),
    category: str = Form(...),
):
    path, sha = services.store_pdf(file)
    tracking_code = services.generate_tracking_code()

    contract = models.Contract(
        owner_id=current_user.id,
        title=title,
        category=category,
        file_path=path,
        file_sha256=sha,
        status="pending_parties",
        tracking_code=tracking_code,
    )
    db.add(contract)
    db.commit()
    db.refresh(contract)
    return {"contract_id": contract.id, "tracking_code": contract.tracking_code}


@router.get("/contracts/invited", response_model=List[schemas.InvitedContractOut], tags=["contracts"])
def get_invited_contracts(current_user: CurrentUser, db: DBDep):
    """
    لیست قراردادهایی که کاربر به عنوان طرف (با match روی phone) در آنها حضور دارد.
    """

    q = (
        db.query(models.ContractParty, models.Contract)
        .join(models.Contract, models.Contract.id == models.ContractParty.contract_id)
        .filter(models.ContractParty.phone == current_user.phone)
        .filter(models.Contract.owner_id != current_user.id)
    )

    rows = q.all()
    results: List[schemas.InvitedContractOut] = []

    for party, contract in rows:
        my_identity_verified = party.identity_verified_at is not None

        signed_count = (
            db.query(func.count(models.Signature.id))
            .filter(
                models.Signature.contract_id == contract.id,
                models.Signature.party_id == party.id,
            )
            .scalar()
        )
        my_signed = signed_count > 0

        # 🔴 اینجا از status محاسبه شده استفاده می‌کنیم
        effective_status = compute_effective_status(contract)

        results.append(
            schemas.InvitedContractOut(
                id=contract.id,
                party_id=party.id,
                title=contract.title,
                category=contract.category,
                tracking_code=contract.tracking_code,
                owner_name=contract.owner_name,
                status=effective_status,
                created_at=contract.created_at,
                my_identity_verified=my_identity_verified,
                my_signed=my_signed,
            )
        )

    return results




@router.get("/contracts/{contract_id}", response_model=schemas.ContractOut, tags=["contracts"])
def get_contract(
    contract_id: int,
    current_user: CurrentUser,
    db: DBDep
):
    contract = db.get(models.Contract, contract_id)
    if not contract:
        raise HTTPException(status_code=404, detail="قرارداد پیدا نشد")

    # اجازه دسترسی:
    # ۱) صاحب قرارداد
    is_owner = contract.owner_id == current_user.id

    # ۲) کسی که به عنوان طرف قرارداد با همین شماره موبایل ثبت شده
    is_party = db.query(models.ContractParty).filter(
        models.ContractParty.contract_id == contract_id,
        models.ContractParty.phone == current_user.phone
    ).first() is not None

    if not (is_owner or is_party):
        # از نظر تجربه کاربری بهتره 404 بدیم تا 403
        raise HTTPException(status_code=404, detail="قرارداد پیدا نشد")

    contract.status = compute_effective_status(contract)
    return contract




@router.get("/contracts", response_model=List[schemas.ContractListItemOut], tags=["contracts"])
def list_contracts(
    current_user: CurrentUser,
    db: DBDep,
    search: Optional[str] = Query(None),
    status_q: Optional[str] = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    from_date: Optional[date] = Query(None, alias="from"),
    to_date: Optional[date] = Query(None, alias="to"),
):
    query = db.query(models.Contract).filter(models.Contract.owner_id == current_user.id)
    query = services.apply_contract_filters(query, search, status_q, from_date, to_date)
    query = query.order_by(models.Contract.created_at.desc())
    items = query.offset((page - 1) * limit).limit(limit).all()

    # 🔴 اینجا status نمایشی را محاسبه می‌کنیم
    for c in items:
        c.status = compute_effective_status(c)

    return items





# ---------- Parties ----------
@router.post("/contracts/{contract_id}/parties", response_model=List[schemas.PartyOut], tags=["parties"])
def upsert_parties(contract_id: int, payload: schemas.PartiesIn, current_user: CurrentUser, db: DBDep):
    contract = db.get(models.Contract, contract_id)
    if not contract or contract.owner_id != current_user.id:
        raise HTTPException(status_code=404, detail="قرارداد یافت نشد.")

    db.query(models.ContractParty).filter(models.ContractParty.contract_id == contract_id).delete()

    parties = []
    for p in payload.parties:
        party = models.ContractParty(
            contract_id=contract_id,
            first_name=p.first_name,
            last_name=p.last_name,
            email=p.email,
            phone=p.phone,
        )
        db.add(party)
        parties.append(party)

    contract.status = "pending_identity"
    db.add(contract)
    db.commit()

    for p in parties:
        db.refresh(p)

    return parties


# ---------- Identity (mock) ----------
@router.post("/contracts/{contract_id}/identity/check", tags=["identity"])
def identity_check(
    contract_id: int,
    payload: schemas.IdentityCheckIn,
    current_user: CurrentUser,
    db: DBDep,
    party_id: int = Query(...),
    request: Request = None,
):
    contract = db.get(models.Contract, contract_id)
    if not contract:
        raise HTTPException(status_code=404, detail="قرارداد یافت نشد.")

    # اول تلاش می‌کنیم بر اساس party_id پیدا کنیم
    party = db.get(models.ContractParty, party_id)

    # اگر پیدا نشد یا مال این قرارداد نبود، یک بار دیگر
    # بر اساس شماره موبایل کاربر و contract_id سعی می‌کنیم
    if not party or party.contract_id != contract_id:
        party = (
            db.query(models.ContractParty)
            .filter(
                models.ContractParty.contract_id == contract_id,
                models.ContractParty.phone == current_user.phone,
            )
            .first()
        )

    # اگر باز هم چیزی پیدا نشد، یعنی واقعاً این کاربر طرف این قرارداد نیست
    if not party or party.contract_id != contract_id:
        raise HTTPException(status_code=404, detail="طرف قرارداد یافت نشد.")

    # ➊ اجازه دسترسی کلی به قرارداد:
    is_owner = (contract.owner_id == current_user.id)
    is_party_on_contract = (
        db.query(models.ContractParty)
        .filter(
            models.ContractParty.contract_id == contract_id,
            models.ContractParty.phone == current_user.phone,
        )
        .first()
        is not None
    )

    if not (is_owner or is_party_on_contract):
        raise HTTPException(status_code=404, detail="قرارداد یافت نشد.")

    # ➋ اگر خودش صاحب این party خاص نیست ولی صاحب قرارداده، اشکالی نداره
    if not is_owner and party.phone != current_user.phone:
        raise HTTPException(status_code=404, detail="دسترسی ندارید.")

    if payload.country_code.upper() == "IR" and not services.is_valid_iran_national_id(payload.national_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="کد ملی نامعتبر است.",
        )

    party.first_name = payload.first_name
    party.last_name = payload.last_name
    party.father_name = payload.father_name
    party.national_id = payload.national_id
    party.birth_date = payload.birth_date
    party.phone = payload.phone
    party.identity_verified_at = datetime.utcnow()
    party.ip_address = request.client.host if request else None
    party.status = "verified"

    db.add(party)
    db.commit()
    db.refresh(party)

    return {"party_id": party.id, "verified": True}



@router.get(
    "/contracts/{contract_id}/identity/status",
    response_model=schemas.IdentityStatusOut,
    tags=["identity"],
)
def identity_status(contract_id: int, current_user: CurrentUser, db: DBDep):
    contract = db.get(models.Contract, contract_id)
    if not contract:
        raise HTTPException(status_code=404, detail="قرارداد یافت نشد.")

    # صاحب قرارداد؟
    is_owner = contract.owner_id == current_user.id

    # طرف قرارداد با همین شماره موبایل؟
    is_party = (
        db.query(models.ContractParty)
        .filter(
            models.ContractParty.contract_id == contract_id,
            models.ContractParty.phone == current_user.phone,
        )
        .first()
        is not None
    )

    # اگر نه صاحب است نه طرف قرارداد → ۴۰۴
    if not (is_owner or is_party):
        raise HTTPException(status_code=404, detail="قرارداد یافت نشد.")

    # اینجا دیگه می‌تونه وضعیت همه طرفین رو برگردونه
    parties = (
        db.query(models.ContractParty)
        .filter(models.ContractParty.contract_id == contract_id)
        .order_by(models.ContractParty.id.asc())
        .all()
    )

    items = [schemas.IdentityStatusItemOut.model_validate(p) for p in parties]
    return schemas.IdentityStatusOut(contract_id=contract_id, parties=items)




# ---------- Signatures ----------
@router.post("/contracts/{contract_id}/signatures", response_model=schemas.SignatureOut, tags=["signatures"])
def upload_signature(
    contract_id: int,
    current_user: CurrentUser,
    db: DBDep,
    image: UploadFile = File(...),
    party_id: int = Form(...),
):
    contract = db.get(models.Contract, contract_id)
    if not contract:
        raise HTTPException(status_code=404, detail="قرارداد یافت نشد.")

    # --- ۱) پیدا کردن طرف قرارداد ---
    party = db.get(models.ContractParty, party_id)

    if not party or party.contract_id != contract_id:
        party = (
            db.query(models.ContractParty)
            .filter(
                models.ContractParty.contract_id == contract_id,
                models.ContractParty.phone == current_user.phone,
            )
            .first()
        )

    if not party or party.contract_id != contract_id:
        raise HTTPException(status_code=404, detail="طرف قرارداد یافت نشد.")

    # --- ۲) پرمیشن: صاحب قرارداد یا خودِ همین طرف؟ ---
    is_owner = contract.owner_id == current_user.id
    is_party = (party.phone == current_user.phone)

    if not (is_owner or is_party):
        raise HTTPException(status_code=404, detail="دسترسی ندارید.")

    # --- ۳) ذخیره امضا ---
    fernet = get_fernet()
    path_enc, sha, mime, size = services.store_signature(image, fernet)

    sig = models.Signature(
        contract_id=contract_id,
        party_id=party.id,
        path_enc=path_enc,
        image_sha256=sha,
        mime=mime,
        size=size,
    )
    db.add(sig)

    # امضای پروفایل کاربر را هم آپدیت کن
    current_user.signature_path_enc = path_enc
    current_user.signature_sha256 = sha
    current_user.signature_mime = mime
    db.add(current_user)

    # اگر هنوز تو فاز قبل بود، ببَرَش روی signing
    if contract.status in ("pending_identity", "pending_parties"):
        contract.status = "signing"

    # --- ۴) اگر همه طرف‌ها امضا داشته باشند → وضعیت قرارداد را signed_by_all کن ---
    parties = (
        db.query(models.ContractParty)
        .filter(models.ContractParty.contract_id == contract_id)
        .all()
    )

    if parties:
        all_signed = True
        for p in parties:
            cnt = (
                db.query(func.count(models.Signature.id))
                .filter(
                    models.Signature.contract_id == contract_id,
                    models.Signature.party_id == p.id,
                )
                .scalar()
            )
            if cnt == 0:
                all_signed = False
                break

        if all_signed:
            contract.status = "signed_by_all"

    db.add(contract)

    db.commit()
    db.refresh(sig)

    return schemas.SignatureOut(
        signature_id=sig.id,
        image_sha256=sig.image_sha256,
        mime=sig.mime,
        size=size,
    )




@router.get("/contracts/{contract_id}/signatures/{signature_id}", response_model=schemas.SignatureOut, tags=["signatures"])
def get_signature_meta(contract_id: int, signature_id: int, current_user: CurrentUser, db: DBDep):
    contract = db.get(models.Contract, contract_id)
    if not contract or contract.owner_id != current_user.id:
        raise HTTPException(status_code=404, detail="قرارداد یافت نشد.")

    sig = db.get(models.Signature, signature_id)
    if not sig or sig.contract_id != contract_id:
        raise HTTPException(status_code=404, detail="امضا یافت نشد.")

    return schemas.SignatureOut(
        signature_id=sig.id,
        image_sha256=sig.image_sha256,
        mime=sig.mime,
        size=sig.size,
    )

from fastapi.responses import FileResponse

from fastapi import Query

@router.get("/contracts/{contract_id}/download", tags=["contracts"])
def download_contract(
    contract_id: int,
    current_user: CurrentUser,
    db: DBDep,
    party_id: int | None = Query(None),
):
    contract = db.get(models.Contract, contract_id)
    if not contract:
        raise HTTPException(status_code=404, detail="قرارداد یافت نشد.")

    is_owner = contract.owner_id == current_user.id

    party_match = None
    if party_id is not None:
        party_match = db.query(models.ContractParty).filter(
            models.ContractParty.id == party_id,
            models.ContractParty.contract_id == contract_id
        ).first()
        # اجازه فقط اگر همین کاربر صاحب این شماره است
        if party_match and party_match.phone != current_user.phone:
            party_match = None

    if party_match:
        is_party = True
    else:
        # fallback قدیمی بر پایه phone
        is_party = db.query(models.ContractParty).filter_by(
            contract_id=contract_id,
            phone=current_user.phone
        ).first() is not None

    if not (is_owner or is_party):
        raise HTTPException(status_code=404, detail="قرارداد یافت نشد.")

    path = contract.file_path
    if not path or not os.path.exists(path):
        raise HTTPException(status_code=404, detail="فایل قرارداد موجود نیست.")

    return FileResponse(path, media_type="application/pdf", filename=f"contract-{contract_id}.pdf")

# ---------- Finalize ----------
@router.post("/contracts/{contract_id}/finalize", tags=["contracts"])
def finalize_contract(contract_id: int, current_user: CurrentUser, db: DBDep):
    from sqlalchemy import func

    contract = db.get(models.Contract, contract_id)
    if not contract or contract.owner_id != current_user.id:
        raise HTTPException(status_code=404, detail="قرارداد یافت نشد.")

    if not contract.file_path or not contract.file_sha256:
        raise HTTPException(status_code=400, detail="فایل قرارداد موجود نیست.")

    parties = (
        db.query(models.ContractParty)
        .filter(models.ContractParty.contract_id == contract_id)
        .all()
    )
    if not parties:
        raise HTTPException(status_code=400, detail="طرف قرارداد ثبت نشده است.")

    not_verified = [p for p in parties if p.identity_verified_at is None]
    if not_verified:
        raise HTTPException(status_code=400, detail="همه طرف‌ها احراز هویت نشده‌اند.")

    for p in parties:
        count = (
            db.query(func.count(models.Signature.id))
            .filter(
                models.Signature.contract_id == contract_id,
                models.Signature.party_id == p.id,
            )
            .scalar()
        )
        if count == 0:
            raise HTTPException(status_code=400, detail=f"طرف {p.id} هنوز امضا نکرده است.")

        # اگر حداقل یک امضا دارد:
        p.signed_at = datetime.utcnow()
        p.status = "signed"
        db.add(p)


    signatures = (
        db.query(models.Signature)
        .filter(models.Signature.contract_id == contract_id)
        .all()
    )

    contract.status = "signed_by_all"
    db.add(contract)
    db.commit()
    db.refresh(contract)

    receipt = services.build_receipt(contract, signatures)
    path = services.finalize_receipt_path(contract.id)
    services.save_receipt_json(receipt, path)

    return receipt


# ---------- Notifications ----------
# ---------- Notifications ----------
@router.post("/notifications/sms", tags=["notifications"])
def send_sms(payload: schemas.SmsIn, current_user: CurrentUser, db: DBDep):
    print(f"[SMS MOCK] to={payload.to} template={payload.template} meta={payload.meta}")

    notification = models.Notification(
        contract_id=None,  # این SMS مستقل از قرارداد است
        party_id=None,
        channel="sms",
        to_value=payload.to,
        template=payload.template,
        payload_json=json.dumps(payload.meta or {}, ensure_ascii=False),
        sent_at=datetime.utcnow(),
    )
    db.add(notification)
    db.commit()
    return {"detail": "SMS mock ثبت شد."}



@router.post("/notifications/resend/{party_id}", tags=["notifications"])
def resend_sms_for_party(party_id: int, current_user: CurrentUser, db: DBDep):
    party = db.get(models.ContractParty, party_id)
    if not party:
        raise HTTPException(status_code=404, detail="طرف قرارداد یافت نشد.")

    contract = db.get(models.Contract, party.contract_id)
    if not contract or contract.owner_id != current_user.id:
        raise HTTPException(status_code=404, detail="دسترسی ندارید.")

    to = party.phone
    template = "contract_reminder"
    meta = {"contract_id": contract.id, "tracking_code": contract.tracking_code}

    print(f"[SMS MOCK] to={to} template={template} meta={meta}")

    notification = models.Notification(
        contract_id=contract.id,
        party_id=party.id,
        channel="sms",
        to_value=to,
        template=template,
        payload_json=json.dumps(meta, ensure_ascii=False),
        sent_at=datetime.utcnow(),
    )
    db.add(notification)
    db.commit()
    return {"detail": "SMS mock مجدد ثبت شد."}
