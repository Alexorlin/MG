import ctypes
from ctypes import wintypes
import hashlib
import json
import os
import secrets
import shutil
from datetime import datetime, timedelta, timezone
import jwt
from passlib.context import CryptContext

_CA_STORAGE_DIR = os.path.abspath(
    os.environ.get("EDS_CA_STORAGE_DIR")
    or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ca_storage")
)


def _resolve_vault_dir() -> str:
    explicit_dir = os.environ.get("EDS_SECRETS_DIR")
    if explicit_dir:
        return os.path.abspath(explicit_dir)
    inst_id = hashlib.sha256(_CA_STORAGE_DIR.lower().encode("utf-8")).hexdigest()[:12]
    if os.name == "nt":
        base_appdata = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base_appdata, "EDS_Security_Vault", f"inst_{inst_id}")
    return os.path.join(os.path.expanduser("~"), ".config", "eds_security_vault", f"inst_{inst_id}")


VAULT_DIR = _resolve_vault_dir()
_DPAPI_SECRETS_FILE = os.path.join(VAULT_DIR, "server_secrets.dpapi")
_PLAIN_FALLBACK_FILE = os.path.join(VAULT_DIR, ".server_secrets.json")
_LEGACY_SECRETS_FILE = os.path.join(_CA_STORAGE_DIR, ".server_secrets.json")
_LEGACY_ADMIN_CREDS = os.path.join(_CA_STORAGE_DIR, "admin_credentials.txt")
ADMIN_CREDENTIALS_FILE = os.path.join(VAULT_DIR, "admin_credentials.txt")


if os.name == "nt":
    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p


def _dpapi_encrypt(raw_bytes: bytes) -> bytes:
    buf = ctypes.create_string_buffer(raw_bytes, len(raw_bytes))
    blob_in = _DataBlob(len(raw_bytes), buf)
    blob_out = _DataBlob()
    if not _crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        "EDS_Server_Secrets",
        None,
        None,
        None,
        0x01,
        ctypes.byref(blob_out),
    ):
        raise OSError("Windows DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def _dpapi_decrypt(enc_bytes: bytes) -> bytes:
    buf = ctypes.create_string_buffer(enc_bytes, len(enc_bytes))
    blob_in = _DataBlob(len(enc_bytes), buf)
    blob_out = _DataBlob()
    if not _crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        None,
        None,
        None,
        0x01,
        ctypes.byref(blob_out),
    ):
        raise OSError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def _read_vault_secrets() -> dict:
    if os.name == "nt" and os.path.exists(_DPAPI_SECRETS_FILE):
        try:
            with open(_DPAPI_SECRETS_FILE, "rb") as f:
                raw = _dpapi_decrypt(f.read())
            return json.loads(raw.decode("utf-8"))
        except Exception:
            pass
    if os.path.exists(_PLAIN_FALLBACK_FILE):
        try:
            with open(_PLAIN_FALLBACK_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def _write_vault_secrets(data: dict) -> None:
    os.makedirs(VAULT_DIR, mode=0o700, exist_ok=True)
    raw = json.dumps(data, indent=2).encode("utf-8")
    if os.name == "nt":
        try:
            enc = _dpapi_encrypt(raw)
            tmp = _DPAPI_SECRETS_FILE + ".tmp"
            with open(tmp, "wb") as f:
                f.write(enc)
            os.replace(tmp, _DPAPI_SECRETS_FILE)
            if os.path.exists(_PLAIN_FALLBACK_FILE):
                os.remove(_PLAIN_FALLBACK_FILE)
            return
        except Exception:
            pass
    tmp = _PLAIN_FALLBACK_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(raw.decode("utf-8"))
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, _PLAIN_FALLBACK_FILE)


def _migrate_legacy_files_from_ca_storage() -> dict:
    migrated = {}
    if os.path.exists(_LEGACY_SECRETS_FILE):
        try:
            with open(_LEGACY_SECRETS_FILE, "r", encoding="utf-8") as f:
                migrated = json.load(f)
            _write_vault_secrets(migrated)
            os.remove(_LEGACY_SECRETS_FILE)
        except Exception:
            pass
    if os.path.exists(_LEGACY_ADMIN_CREDS):
        try:
            os.makedirs(VAULT_DIR, mode=0o700, exist_ok=True)
            if not os.path.exists(ADMIN_CREDENTIALS_FILE):
                shutil.move(_LEGACY_ADMIN_CREDS, ADMIN_CREDENTIALS_FILE)
            else:
                os.remove(_LEGACY_ADMIN_CREDS)
        except Exception:
            pass
    return migrated


def _load_or_create_local_secrets() -> dict:
    """Завантажує або ініціалізує серверні секрети у відокремленому сховищі профілю ОС (Windows DPAPI / chmod 600)."""
    os.makedirs(VAULT_DIR, mode=0o700, exist_ok=True)
    data = _read_vault_secrets()
    if not data:
        data = _migrate_legacy_files_from_ca_storage()
    elif os.path.exists(_LEGACY_SECRETS_FILE) or os.path.exists(_LEGACY_ADMIN_CREDS):
        _migrate_legacy_files_from_ca_storage()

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

    if updated or (os.name == "nt" and not os.path.exists(_DPAPI_SECRETS_FILE)):
        _write_vault_secrets(data)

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
