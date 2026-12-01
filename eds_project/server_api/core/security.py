import json
import os
import secrets
from datetime import datetime, timedelta, timezone
import jwt
from passlib.context import CryptContext

_STORAGE_DIR = os.environ.get("EDS_CA_STORAGE_DIR") or os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "ca_storage"
)
_SECRETS_FILE = os.path.join(_STORAGE_DIR, ".server_secrets.json")
ADMIN_CREDENTIALS_FILE = os.path.join(_STORAGE_DIR, "admin_credentials.txt")


def _load_or_create_local_secrets() -> dict:
    """Генерує 256-бітні серверні секрети через CSPRNG та зберігає локально поза репозиторієм."""
    os.makedirs(_STORAGE_DIR, exist_ok=True)
    data = {}
    if os.path.exists(_SECRETS_FILE):
        try:
            with open(_SECRETS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = {}

    updated = False
    defaults = {
        "jwt_secret_key": lambda: secrets.token_hex(32),
        "audit_hmac_key": lambda: secrets.token_hex(32),
        "ca_passphrase": lambda: secrets.token_hex(32),
        "tsa_passphrase": lambda: secrets.token_hex(32),
        "admin_initial_password": lambda: secrets.token_urlsafe(14),
    }
    for key, generator in defaults.items():
        if not data.get(key):
            data[key] = generator()
            updated = True

    if updated:
        with open(_SECRETS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    return data


_LOCAL_SECRETS = _load_or_create_local_secrets()

SECRET_KEY = os.environ.get("EDS_SECRET_KEY") or _LOCAL_SECRETS["jwt_secret_key"]
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 120

AUDIT_HMAC_KEY = (os.environ.get("EDS_AUDIT_HMAC_KEY") or _LOCAL_SECRETS["audit_hmac_key"]).encode("utf-8")
CA_KEY_PASSPHRASE = (os.environ.get("EDS_CA_PASSPHRASE") or _LOCAL_SECRETS["ca_passphrase"]).encode("utf-8")
TSA_KEY_PASSPHRASE = (os.environ.get("EDS_TSA_PASSPHRASE") or _LOCAL_SECRETS["tsa_passphrase"]).encode("utf-8")

ADMIN_BOOTSTRAP_USERNAME = os.environ.get("EDS_ADMIN_USERNAME", "admin")
ADMIN_BOOTSTRAP_PASSWORD = os.environ.get("EDS_ADMIN_PASSWORD") or _LOCAL_SECRETS["admin_initial_password"]
DB_PASSWORD = os.environ.get("EDS_DB_PASSWORD") or _LOCAL_SECRETS.get("db_password", "")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()
    expire = (
        datetime.now(timezone.utc) + expires_delta
        if expires_delta
        else datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
