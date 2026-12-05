import os
import json
import shutil
import hmac
import hashlib
from typing import Tuple, Optional, Dict, Any
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from .models import Signature, Document
from core.security import AUDIT_HMAC_KEY, VAULT_DIR

GENESIS_HASH = "0" * 64


def _get_anchor_path() -> str:
    explicit = os.environ.get("EDS_CHAIN_ANCHOR_FILE")
    if explicit:
        return explicit
    os.makedirs(VAULT_DIR, mode=0o700, exist_ok=True)
    vault_anchor = os.path.join(VAULT_DIR, "audit_chain_anchor.json")
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    legacy_anchor = os.path.join(os.environ.get("EDS_CA_STORAGE_DIR", os.path.join(base_dir, "ca_storage")), "audit_chain_anchor.json")
    if os.path.exists(legacy_anchor) and not os.path.exists(vault_anchor):
        try:
            shutil.move(legacy_anchor, vault_anchor)
        except OSError:
            pass
    return vault_anchor


def _compute_anchor_mac(total_records: int, last_id: int, head_hash: str) -> str:
    payload = f"anchor|{total_records}|{last_id}|{head_hash}".encode("utf-8")
    return hmac.new(AUDIT_HMAC_KEY, payload, hashlib.sha256).hexdigest()


def _save_chain_anchor(total_records: int, last_id: int, head_hash: str) -> None:
    anchor_path = _get_anchor_path()
    data = {
        "total_records": total_records,
        "last_id": last_id,
        "head_hash": head_hash,
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "anchor_mac": _compute_anchor_mac(total_records, last_id, head_hash),
    }
    tmp_path = anchor_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp_path, anchor_path)


def _load_chain_anchor() -> Optional[Dict[str, Any]]:
    anchor_path = _get_anchor_path()
    if not os.path.exists(anchor_path):
        return None
    with open(anchor_path, "r", encoding="utf-8") as f:
        return json.load(f)


def sync_chain_anchor_if_missing(db: Session) -> None:
    """Ініціалізує зовнішній якір голови геш-ланцюга, якщо файл якоря ще не створено."""
    if os.path.exists(_get_anchor_path()):
        return
    signatures = db.query(Signature).order_by(Signature.id.asc()).all()
    if not signatures:
        return
    expected_prev = GENESIS_HASH
    for sig in signatures:
        if sig.prev_hash != expected_prev or sig.record_hash != sig.calculate_record_hash():
            return
        expected_prev = sig.record_hash
    _save_chain_anchor(len(signatures), signatures[-1].id, signatures[-1].record_hash)


def get_latest_signature_hash(db: Session) -> str:
    last_sig = db.query(Signature).order_by(Signature.id.desc()).first()
    if last_sig and last_sig.record_hash:
        return last_sig.record_hash
    return GENESIS_HASH


def append_signature_to_chain(
    db: Session,
    document_id: int,
    user_id: int,
    signature_data: str,
    algorithm: str = "RSA-2048",
    is_valid: bool = True,
    tsa_token: Optional[str] = None,
    tsa_timestamp: Optional[datetime] = None
) -> Signature:
    """Додає новий запис до append-only журналу аудиту (HMAC-SHA256 Hash Chain) та оновлює зовнішній якір."""
    prev_hash = get_latest_signature_hash(db)
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    tsa_ts_naive = tsa_timestamp.replace(tzinfo=None, microsecond=0) if tsa_timestamp else None

    new_sig = Signature(
        document_id=document_id,
        user_id=user_id,
        algorithm=algorithm,
        signature_data=signature_data,
        timestamp=now,
        is_valid=is_valid,
        prev_hash=prev_hash,
        tsa_token=tsa_token,
        tsa_timestamp=tsa_ts_naive
    )

    db.add(new_sig)
    db.flush()
    db.refresh(new_sig)

    new_sig.record_hash = new_sig.calculate_record_hash()
    db.commit()
    db.refresh(new_sig)

    total_count = db.query(Signature).count()
    _save_chain_anchor(total_count, new_sig.id, new_sig.record_hash)

    return new_sig


def verify_chain_integrity(db: Session) -> Tuple[bool, str, Optional[int]]:
    """Перевіряє цілісність таблиці documents (HMAC маршрутів ACL) та append-only ланцюга signatures із зовнішнім якорем."""
    documents = db.query(Document).order_by(Document.id.asc()).all()
    valid_doc_ids = set()
    for doc in documents:
        if not doc.verify_doc_mac():
            return (
                False,
                f"КРИТИЧНО: Виявлено несанкціоновану модифікацію маршруту погодження (ACL), контейнера мультипідпису "
                f"або метаданих у таблиці documents (ID={doc.id})!",
                doc.id
            )
        valid_doc_ids.add(doc.id)

    signatures = db.query(Signature).order_by(Signature.id.asc()).all()

    try:
        anchor = _load_chain_anchor()
    except Exception:
        return False, "КРИТИЧНО: Пошкоджено файл зовнішнього якоря журналу аудиту!", None

    if anchor is not None:
        try:
            expected_mac = _compute_anchor_mac(
                int(anchor["total_records"]),
                int(anchor["last_id"]),
                str(anchor["head_hash"])
            )
        except Exception:
            return False, "КРИТИЧНО: Некоректна структура зовнішнього якоря журналу аудиту!", None

        if not hmac.compare_digest(str(anchor.get("anchor_mac", "")), expected_mac):
            return False, "КРИТИЧНО: Порушено код автентифікації HMAC зовнішнього якоря журналу аудиту!", None

    if not signatures:
        if anchor is not None and int(anchor["total_records"]) > 0:
            return (
                False,
                f"КРИТИЧНО: Виявлено повне видалення записів журналу аудиту! "
                f"За зовнішнім якорем очікувалося {anchor['total_records']} записів (останній ID={anchor['last_id']}).",
                int(anchor["last_id"])
            )
        return True, "Журнал аудиту порожній. Цілісність не порушена.", None

    expected_prev = GENESIS_HASH

    for sig in signatures:
        if sig.document_id is not None and sig.document_id not in valid_doc_ids:
            return (
                False,
                f"КРИТИЧНО: Запис підпису ID={sig.id} посилається на відсутній або видалений документ ID={sig.document_id}!",
                sig.id
            )

        if sig.prev_hash != expected_prev:
            return (
                False,
                f"КРИТИЧНО: Порушено зв'язок геш-ланцюжка перед або на записі ID={sig.id} "
                f"(виявлено видалення попередніх рядків або підміну prev_hash)!",
                sig.id
            )

        calculated_hash = sig.calculate_record_hash()
        if not hmac.compare_digest(sig.record_hash or "", calculated_hash):
            return (
                False,
                f"КРИТИЧНО: Виявлено підміну даних або невірний код автентифікації HMAC у записі ID={sig.id}!",
                sig.id
            )

        expected_prev = sig.record_hash

    if anchor is not None:
        last_sig = signatures[-1]
        if (
            last_sig.record_hash != anchor["head_hash"]
            or last_sig.id != int(anchor["last_id"])
            or len(signatures) != int(anchor["total_records"])
        ):
            return (
                False,
                f"КРИТИЧНО: Виявлено видалення хвостових записів журналу аудиту! "
                f"Останній наявний запис у БД має ID={last_sig.id} (всього {len(signatures)}), "
                f"а за зовнішнім якорем очікувався ID={anchor['last_id']} (всього {anchor['total_records']}).",
                int(anchor["last_id"])
            )
    else:
        _save_chain_anchor(len(signatures), signatures[-1].id, signatures[-1].record_hash)

    return (
        True,
        f"Успіх: Всі {len(signatures)} записів журналу signatures, {len(documents)} записів documents та зовнішній якір верифіковані (HMAC-SHA256).",
        None
    )
