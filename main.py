from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Depends
from sqlmodel import Session, select
from pydantic import BaseModel

from database import create_db_and_tables, get_session
from models import User
from security import hash_password, verify_password


class UserCredentials(BaseModel):
    username: str
    password: str


@asynccontextmanager
async def lifespan(app: FastAPI):
    create_db_and_tables()
    yield


app = FastAPI(
    title="Sistema de Gestión de Identidades",
    lifespan=lifespan,
)


@app.post("/register", status_code=201)
def register(credentials: UserCredentials, session: Session = Depends(get_session)):
    existing = session.exec(
        select(User).where(User.username == credentials.username)
    ).first()

    if existing:
        raise HTTPException(status_code=400, detail="El username ya está registrado.")

    hashed = hash_password(credentials.password)
    new_user = User(username=credentials.username, hashed_password=hashed)
    session.add(new_user)
    session.commit()
    session.refresh(new_user)

    return {
        "message": "Usuario registrado exitosamente.",
        "user_id": new_user.id,
        "username": new_user.username,
    }


@app.post("/login")
def login(credentials: UserCredentials, session: Session = Depends(get_session)):
    user = session.exec(
        select(User).where(User.username == credentials.username)
    ).first()

    if not user or not verify_password(credentials.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Credenciales inválidas.")

    return {
        "message": "Login exitoso.",
        "username": user.username,
    }


@app.get("/")
def root():
    return {"status": "ok"}