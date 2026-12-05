import os
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker

try:
    from core.security import DB_PASSWORD as _DB_PASSWORD
except ImportError:
    from ..core.security import DB_PASSWORD as _DB_PASSWORD

_DEFAULT_DB_URL = f"postgresql://postgres:{_DB_PASSWORD}@localhost:5432/eds_db"
SQLALCHEMY_DATABASE_URL = os.environ.get("DATABASE_URL", _DEFAULT_DB_URL)

connect_args = {"check_same_thread": False} if "sqlite" in SQLALCHEMY_DATABASE_URL else {}

try:
    engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args=connect_args)
    with engine.connect():
        pass
except Exception:
    SQLALCHEMY_DATABASE_URL = "sqlite:///eds_local.db"
    engine = create_engine(
        SQLALCHEMY_DATABASE_URL,
        connect_args={"check_same_thread": False}
    )
    print("\n[INFO] Служба PostgreSQL недоступна. Використовується локальна база eds_local.db\n")

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def auto_migrate_schema():
    """Перевірка схеми таблиць БД та безпечна ініціалізація облікового запису адміністратора."""
    migrations = [
        ("users", "is_admin", "BOOLEAN DEFAULT FALSE"),
        ("users", "is_active", "BOOLEAN DEFAULT TRUE"),
        ("users", "key_algorithm", "VARCHAR(32) DEFAULT 'RSA-2048'"),
        ("users", "certificate_pem", "TEXT"),
        ("users", "cert_serial", "VARCHAR(64)"),
        ("users", "cert_expires_at", "TIMESTAMP"),
        ("users", "created_at", "TIMESTAMP"),
        ("documents", "file_size", "BIGINT"),
        ("documents", "allowed_signers", "TEXT"),
        ("documents", "multisig_json", "TEXT"),
        ("documents", "is_deleted", "BOOLEAN DEFAULT FALSE"),
        ("documents", "doc_mac", "VARCHAR(64) DEFAULT ''"),
        ("signatures", "algorithm", "VARCHAR(32) DEFAULT 'RSA-2048'"),
        ("signatures", "prev_hash", "VARCHAR(64) DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'"),
        ("signatures", "record_hash", "VARCHAR(64) DEFAULT ''"),
        ("signatures", "tsa_token", "TEXT"),
        ("signatures", "tsa_timestamp", "TIMESTAMP"),
    ]

    try:
        inspector = inspect(engine)
        existing_tables = inspector.get_table_names()
        table_cols = {
            t: {c["name"] for c in inspector.get_columns(t)}
            for t in existing_tables
        }

        for table_name, col_name, col_type in migrations:
            if table_name in existing_tables and col_name not in table_cols.get(table_name, set()):
                try:
                    with engine.begin() as conn:
                        conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}"))
                    table_cols[table_name].add(col_name)
                except Exception:
                    pass
    except Exception:
        pass

    try:
        from .models import User, Document, Signature
        from .hash_chain import GENESIS_HASH, sync_chain_anchor_if_missing
        from core import security

        db = SessionLocal()
        try:
            admin_user = db.query(User).filter(
                User.username == security.ADMIN_BOOTSTRAP_USERNAME
            ).first()

            creds_missing = not os.path.exists(security.ADMIN_CREDENTIALS_FILE)

            if not admin_user:
                admin_user = User(
                    username=security.ADMIN_BOOTSTRAP_USERNAME,
                    password_hash=security.get_password_hash(security.ADMIN_BOOTSTRAP_PASSWORD),
                    is_admin=True,
                    is_active=True,
                    key_algorithm="RSA-4096"
                )
                db.add(admin_user)
                db.commit()
            elif creds_missing or not admin_user.is_admin:
                admin_user.is_admin = True
                admin_user.is_active = True
                if creds_missing:
                    admin_user.password_hash = security.get_password_hash(security.ADMIN_BOOTSTRAP_PASSWORD)
                db.commit()

            if creds_missing and not os.environ.get("EDS_ADMIN_PASSWORD"):
                os.makedirs(os.path.dirname(security.ADMIN_CREDENTIALS_FILE), exist_ok=True)
                with open(security.ADMIN_CREDENTIALS_FILE, "w", encoding="utf-8") as f:
                    f.write(
                        "Локальні облікові дані адміністратора EDS (файл виключено з Git):\n"
                        f"Username: {security.ADMIN_BOOTSTRAP_USERNAME}\n"
                        f"Password: {security.ADMIN_BOOTSTRAP_PASSWORD}\n"
                    )
                print(
                    f"\n[SECURITY] Згенеровано унікальний пароль для '{security.ADMIN_BOOTSTRAP_USERNAME}': "
                    f"{security.ADMIN_BOOTSTRAP_PASSWORD}\n"
                    f"[SECURITY] Збережено локально у: {security.ADMIN_CREDENTIALS_FILE}\n"
                )
            elif os.path.exists(security.ADMIN_CREDENTIALS_FILE):
                print(f"[SECURITY] Локальні дані адміністратора '{security.ADMIN_BOOTSTRAP_USERNAME}': {security.ADMIN_CREDENTIALS_FILE}")

            docs = db.query(Document).order_by(Document.id.asc()).all()
            if docs and any(not d.doc_mac for d in docs):
                for d in docs:
                    if not d.doc_mac:
                        d.doc_mac = d.calculate_doc_mac()
                db.commit()

            sigs = db.query(Signature).order_by(Signature.id.asc()).all()
            if sigs and any(not s.record_hash for s in sigs):
                prev = GENESIS_HASH
                for s in sigs:
                    if not s.record_hash:
                        s.prev_hash = prev
                        s.record_hash = s.calculate_record_hash()
                    prev = s.record_hash
                db.commit()
            sync_chain_anchor_if_missing(db)
        finally:
            db.close()
    except Exception:
        pass
