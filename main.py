import hashlib
import hmac
import os
import secrets
import uuid
from pathlib import Path

from fastapi import Depends, FastAPI, Form, Request, status, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker
from starlette.middleware.sessions import SessionMiddleware


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "users.db"
DATABASE_URL = f"sqlite:///{DB_PATH}"
SESSION_SECRET = os.getenv("SESSION_SECRET", "change-this-secret-key")
UPLOAD_DIR = BASE_DIR / "static" / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, nullable=False, index=True)
    password_hash = Column(String, nullable=False)


class Plant_info(Base):
    __tablename__ = "plant_info"
    id = Column(Integer, primary_key=True, index=True)
    needs = Column(String, nullable=False)
    time = Column(String, nullable=False)
    image = Column(String, nullable=True)  # путь к файлу картинки


app = FastAPI()
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def init_db() -> None:
    Base.metadata.create_all(bind=engine)


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000
    ).hex()
    return f"{salt}${password_hash}"


def verify_password(password: str, stored_value: str) -> bool:
    salt, saved_hash = stored_value.split("$", 1)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000
    ).hex()
    return hmac.compare_digest(password_hash, saved_hash)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_user_by_username(db: Session, username: str):
    return db.query(User).filter(User.username == username).first()


def get_user_by_id(db: Session, user_id: int):
    return db.query(User).filter(User.id == user_id).first()


init_db()


# ───── Auth ─────

@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse(
        request, "register.html", {"error": None},
    )


@app.post("/register")
def register(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    username = username.strip()
    if not username or not password:
        return templates.TemplateResponse(
            request, "register.html",
            {"error": "Заповніть усі поля"},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    if get_user_by_username(db, username):
        return templates.TemplateResponse(
            request, "register.html",
            {"error": "Юзер вже існує"},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    user = User(username=username, password_hash=hash_password(password))
    db.add(user)
    db.commit()
    return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(
        request, "login.html", {"error": None},
    )


@app.post("/login")
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    user = get_user_by_username(db, username.strip())
    if not user or not verify_password(password, user.password_hash):
        return templates.TemplateResponse(
            request, "login.html",
            {"error": "Невірний логін або пароль"},
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    request.session["user_id"] = user.id
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)


# ───── Plants CRUD ─────

@app.get("/", response_class=HTMLResponse)
def home(request: Request, db: Session = Depends(get_db)):
    user_id = request.session.get("user_id")
    user = get_user_by_id(db, user_id) if user_id else None
    plants = db.query(Plant_info).all()
    return templates.TemplateResponse(
        request, "index.html", {"user": user, "plants": plants},
    )


@app.post("/add")
async def add_plant(
    request: Request,
    need1: str = Form(...),
    time: str = Form(...),
    kartinka: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    need1 = need1.strip()
    time_val = time.strip()

    if not need1 or not time_val:
        plants = db.query(Plant_info).all()
        user_id = request.session.get("user_id")
        user = get_user_by_id(db, user_id) if user_id else None
        return templates.TemplateResponse(
            request, "index.html",
            {"user": user, "plants": plants, "error": "Заповніть усі поля"},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    # Сохраняем картинку на диск
    image_path = ""
    if kartinka and kartinka.filename:
        ext = Path(kartinka.filename).suffix  # .png, .jpg и т.д.
        unique_name = f"{uuid.uuid4().hex}{ext}"
        file_path = UPLOAD_DIR / unique_name
        content = await kartinka.read()
        with open(file_path, "wb") as f:
            f.write(content)
        image_path = f"/static/uploads/{unique_name}"

    plant_info = Plant_info(needs=need1, time=time_val, image=image_path)
    db.add(plant_info)
    db.commit()

    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/delete/{plant_id}")
def delete_plant(
    plant_id: int,
    request: Request,
    db: Session = Depends(get_db),
):
    plant = db.query(Plant_info).filter(Plant_info.id == plant_id).first()
    if plant:
        # Удаляем файл картинки с диска
        if plant.image:
            img_file = BASE_DIR / plant.image.lstrip("/")
            if img_file.exists():
                img_file.unlink()
        db.delete(plant)
        db.commit()

    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
