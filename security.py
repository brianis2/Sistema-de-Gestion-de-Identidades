import os
import bcrypt
from dotenv import load_dotenv

load_dotenv()

PEPPER: str = os.environ.get("PASSWORD_PEPPER", "")

if not PEPPER:
    raise RuntimeError("La variable PASSWORD_PEPPER no está configurada.")


def hash_password(plain_password: str) -> str:
    peppered = plain_password + PEPPER
    peppered_bytes = peppered.encode("utf-8")
    hashed_bytes = bcrypt.hashpw(peppered_bytes, bcrypt.gensalt(rounds=12))
    return hashed_bytes.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    peppered = plain_password + PEPPER
    peppered_bytes = peppered.encode("utf-8")
    hashed_bytes = hashed_password.encode("utf-8")
    return bcrypt.checkpw(peppered_bytes, hashed_bytes)