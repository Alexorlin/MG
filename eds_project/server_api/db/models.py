import hmac
import hashlib
from datetime import datetime, timezone
from typing import Optional, List
from sqlalchemy import Integer, String, Text, Boolean, DateTime, ForeignKey, BigInteger
from sqlalchemy.orm import relationship, Mapped, mapped_column
from .database import Base
from core.security import AUDIT_HMAC_KEY


def _utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


class User(Base):
    """ORM-модель користувача, його ролі доступу та сертифіката X.509."""
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    public_key_pem: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    key_algorithm: Mapped[Optional[str]] = mapped_column(String(32), default="RSA-2048", nullable=True)
    certificate_pem: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    cert_serial: Mapped[Optional[str]] = mapped_column(String(64), unique=True, index=True, nullable=True)
    cert_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[Optional[datetime]] = mapped_column(DateTime, default=_utc_now_naive)

    documents: Mapped[List["Document"]] = relationship("Document", back_populates="owner")
    signatures: Mapped[List["Signature"]] = relationship("Signature", back_populates="user")
    revocations: Mapped[List["CertificateRevocation"]] = relationship("CertificateRevocation", back_populates="user")


class Document(Base):
    """ORM-модель електронного документа та маршруту колективного підписання, захищена HMAC-SHA256."""
    __tablename__ = "documents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    filename: Mapped[str] = mapped_column(String(256), nullable=False)
    file_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    file_size: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)
    uploaded_at: Mapped[Optional[datetime]] = mapped_column(DateTime, default=_utc_now_naive)
    owner_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("users.id"))
    allowed_signers: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    multisig_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    doc_mac: Mapped[str] = mapped_column(String(64), default="", nullable=False)

    owner: Mapped[Optional["User"]] = relationship("User", back_populates="documents")
    signatures: Mapped[List["Signature"]] = relationship("Signature", back_populates="document")

    def calculate_doc_mac(self, hmac_key: Optional[bytes] = None) -> str:
        """Обчислює HMAC-SHA256 від метаданих документа, списку ACL (allowed_signers), контейнера мультипідпису та статусу архівації."""
        key = hmac_key if hmac_key is not None else AUDIT_HMAC_KEY
        up_str = self.uploaded_at.strftime("%Y-%m-%d %H:%M:%S") if self.uploaded_at else ""
        size_str = str(self.file_size) if self.file_size is not None else ""
        owner_str = str(self.owner_id) if self.owner_id is not None else ""
        del_flag = "1" if self.is_deleted else "0"
        payload = (
            f"doc|{self.id}|{self.filename}|{self.file_hash}|{size_str}|"
            f"{up_str}|{owner_str}|{self.allowed_signers or ''}|"
            f"{self.multisig_json or ''}|{del_flag}"
        )
        return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def verify_doc_mac(self, hmac_key: Optional[bytes] = None) -> bool:
        if not self.doc_mac:
            return False
        return hmac.compare_digest(self.doc_mac, self.calculate_doc_mac(hmac_key))


class Signature(Base):
    """Незмінний append-only журнал аудиту підписів (HMAC-SHA256 Hash Chain + RFC 3161 TSA)."""
    __tablename__ = "signatures"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    document_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("documents.id"))
    user_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("users.id"))
    algorithm: Mapped[str] = mapped_column(String(32), default="RSA-2048", nullable=False)
    signature_data: Mapped[str] = mapped_column(Text, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=_utc_now_naive, nullable=False)
    is_valid: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), default="0" * 64, nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), index=True, default="", nullable=False)
    tsa_token: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tsa_timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    document: Mapped[Optional["Document"]] = relationship("Document", back_populates="signatures")
    user: Mapped[Optional["User"]] = relationship("User", back_populates="signatures")

    def calculate_record_hash(self, hmac_key: Optional[bytes] = None) -> str:
        """Обчислює HMAC-SHA256 від усіх полів запису аудиту із серверним секретним ключем."""
        key = hmac_key if hmac_key is not None else AUDIT_HMAC_KEY
        ts_str = self.timestamp.strftime("%Y-%m-%d %H:%M:%S") if self.timestamp else ""
        tsa_ts_str = self.tsa_timestamp.strftime("%Y-%m-%d %H:%M:%S") if self.tsa_timestamp else ""
        valid_flag = "1" if self.is_valid else "0"
        payload = (
            f"{self.id}|"
            f"{self.prev_hash}|"
            f"{self.document_id}|"
            f"{self.user_id}|"
            f"{self.algorithm}|"
            f"{self.signature_data}|"
            f"{valid_flag}|"
            f"{ts_str}|"
            f"{tsa_ts_str}|"
            f"{self.tsa_token or ''}"
        )
        return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


class CertificateRevocation(Base):
    """ORM-модель списку відкликаних сертифікатів (CRL)."""
    __tablename__ = "certificate_revocations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    certificate_serial: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    user_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    revoked_at: Mapped[datetime] = mapped_column(DateTime, default=_utc_now_naive, nullable=False)
    reason: Mapped[str] = mapped_column(String(64), default="KeyCompromise", nullable=False)

    user: Mapped[Optional["User"]] = relationship("User", back_populates="revocations")
