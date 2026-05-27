from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from .db import Base, engine, SessionLocal
from . import models
from .api import router as api_router
from .security import get_password_hash


def seed_data():
    db = SessionLocal()
    try:
        phone = "09123456789"
        email = "test@example.com"
        user = db.query(models.User).filter(models.User.phone == phone).first()
        if not user:
            user = models.User(
                email=email,
                phone=phone,
                password_hash=get_password_hash("password123"),
            )
            db.add(user)
            db.commit()
            db.refresh(user)

        contract = (
            db.query(models.Contract)
            .filter(models.Contract.owner_id == user.id)
            .first()
        )
        if not contract:
            contract = models.Contract(
                owner_id=user.id,
                title="نمونه قرارداد تست",
                category="تست",
                file_path="data/contracts/sample.pdf",
                file_sha256="dummy",
                status="pending_parties",
                tracking_code="DEMO123456",
            )
            db.add(contract)
            db.commit()
            db.refresh(contract)

        parties = (
            db.query(models.ContractParty)
            .filter(models.ContractParty.contract_id == contract.id)
            .all()
        )
        if not parties:
            p1 = models.ContractParty(
                contract_id=contract.id,
                first_name="علی",
                last_name="نمونه",
                email="ali@example.com",
                phone="09111111111",
            )
            p2 = models.ContractParty(
                contract_id=contract.id,
                first_name="مریم",
                last_name="نمونه",
                email="maryam@example.com",
                phone="09222222222",
            )
            db.add_all([p1, p2])
            db.commit()
    finally:
        db.close()


def create_app() -> FastAPI:
    app = FastAPI(
        title="Emzano API",
        version="0.1.0",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
        allow_credentials=True,
    )

    @app.on_event("startup")
    def on_startup():
        Base.metadata.create_all(bind=engine)
        seed_data()

    app.include_router(api_router)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    return app


app = create_app()

app.mount("/", StaticFiles(directory="app/static", html=True), name="static")
