import os
import base64
import hashlib
import secrets
import datetime
from typing import Tuple, Optional, Dict, Any, List
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.exceptions import InvalidSignature

from .ca_manager import CertificateAuthority, get_ca
from .security import TSA_KEY_PASSPHRASE


def _der_tlv(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 0x80:
        len_bytes = bytes([length])
    else:
        raw_len = length.to_bytes((length.bit_length() + 7) // 8, "big")
        len_bytes = bytes([0x80 | len(raw_len)]) + raw_len
    return bytes([tag]) + len_bytes + value


def _der_int(n: int) -> bytes:
    if n == 0:
        return _der_tlv(0x02, b"\x00")
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for arc in parts[2:]:
        if arc == 0:
            out.append(0)
        else:
            chunks = []
            val = arc
            while val > 0:
                chunks.append(val & 0x7F)
                val >>= 7
            chunks.reverse()
            for i in range(len(chunks) - 1):
                out.append(chunks[i] | 0x80)
            out.append(chunks[-1])
    return _der_tlv(0x06, bytes(out))


def _decode_der_oid(val: bytes) -> str:
    if not val:
        return ""
    first = val[0]
    arcs = [min(first // 40, 2), first - min(first // 40, 2) * 40]
    cur = 0
    for b in val[1:]:
        cur = (cur << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(cur)
            cur = 0
    return ".".join(str(a) for a in arcs)


def _read_der_tlv(buf: bytes, idx: int = 0) -> Tuple[int, bytes, bytes, int]:
    tag = buf[idx]
    start = idx
    idx += 1
    first = buf[idx]
    idx += 1
    if first < 0x80:
        length = first
    else:
        n_len = first & 0x7F
        length = int.from_bytes(buf[idx:idx + n_len], "big")
        idx += n_len
    end = idx + length
    return tag, buf[idx:end], buf[start:end], end


def _iter_der(buf: bytes) -> List[Tuple[int, bytes, bytes]]:
    idx = 0
    items = []
    while idx < len(buf):
        tag, val, raw, idx = _read_der_tlv(buf, idx)
        items.append((tag, val, raw))
    return items


class TimeStampingAuthority:
    """Служба позначок часу TSA з формуванням ASN.1 DER CMS TimeStampToken (RFC 3161)."""

    TSA_POLICY_OID = "1.3.6.1.4.1.58557.1.1"
    SHA256_OID = "2.16.840.1.101.3.4.2.1"
    MSG_DIGEST_ATTR_OID = "1.2.840.113549.1.9.4"

    def __init__(
        self,
        ca_instance: Optional[CertificateAuthority] = None,
        storage_dir: Optional[str] = None
    ):
        self.ca = ca_instance or get_ca()

        if storage_dir is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            default_tsa_dir = os.path.join(os.environ.get("EDS_CA_STORAGE_DIR", os.path.join(base_dir, "ca_storage")), "tsa")
            storage_dir = os.environ.get("EDS_TSA_STORAGE_DIR", default_tsa_dir)

        self.storage_dir = storage_dir
        os.makedirs(self.storage_dir, exist_ok=True)

        self.tsa_key_path = os.path.join(self.storage_dir, "tsa.key")
        self.tsa_cert_path = os.path.join(self.storage_dir, "tsa.crt")

        self.tsa_key = None
        self.tsa_cert = None
        self.tsa_cert_pem = None
        self._initialize_tsa()

    def _save_encrypted_tsa_key(self):
        with open(self.tsa_key_path, "wb") as f:
            f.write(self.tsa_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(TSA_KEY_PASSPHRASE)
            ))

    def _initialize_tsa(self):
        if os.path.exists(self.tsa_key_path) and os.path.exists(self.tsa_cert_path):
            with open(self.tsa_key_path, "rb") as f:
                raw_key = f.read()
            try:
                self.tsa_key = serialization.load_pem_private_key(raw_key, password=TSA_KEY_PASSPHRASE)
            except TypeError:
                self.tsa_key = serialization.load_pem_private_key(raw_key, password=None)
                self._save_encrypted_tsa_key()

            with open(self.tsa_cert_path, "rb") as f:
                cert_bytes = f.read()
                self.tsa_cert = x509.load_pem_x509_certificate(cert_bytes)
                self.tsa_cert_pem = cert_bytes.decode("utf-8")
        else:
            self._generate_tsa_credentials()

    def _generate_tsa_credentials(self):
        self.tsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_pem = self.tsa_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        cert_pem, _, _ = self.ca.issue_user_certificate(
            username="EDS Official Time-Stamping Authority",
            public_key_pem=pub_pem,
            days_valid=1825,
            organization="EDS Document Management TSA Service",
            extended_key_usages=[ExtendedKeyUsageOID.TIME_STAMPING]
        )

        self.tsa_cert_pem = cert_pem
        self.tsa_cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
        self._save_encrypted_tsa_key()

        with open(self.tsa_cert_path, "wb") as f:
            f.write(cert_pem.encode("utf-8"))

    @staticmethod
    def _normalize_imprint_bytes(data_or_hash: bytes | str) -> bytes:
        if isinstance(data_or_hash, str):
            clean = data_or_hash.strip()
            if len(clean) == 64 and all(c in "0123456789abcdefABCDEF" for c in clean):
                return bytes.fromhex(clean)
            return hashlib.sha256(clean.encode("utf-8")).digest()
        return hashlib.sha256(data_or_hash).digest()

    def _encode_tst_info_der(
        self,
        imprint_digest: bytes,
        serial_number: int,
        gen_time: datetime.datetime
    ) -> bytes:
        """Кодує структуру TSTInfo у бінарний формат ITU-T X.690 ASN.1 DER (RFC 3161 п. 2.4.2)."""
        alg_id = _der_tlv(0x30, _der_oid(self.SHA256_OID) + _der_tlv(0x05, b""))
        msg_imprint = _der_tlv(0x30, alg_id + _der_tlv(0x04, imprint_digest))
        gen_time_der = _der_tlv(0x18, gen_time.strftime("%Y%m%d%H%M%SZ").encode("ascii"))
        ordering_der = _der_tlv(0x01, b"\xff")

        tst_seq_body = (
            _der_int(1)
            + _der_oid(self.TSA_POLICY_OID)
            + msg_imprint
            + _der_int(serial_number)
            + gen_time_der
            + ordering_der
        )
        return _der_tlv(0x30, tst_seq_body)

    def _decode_tst_info_der(self, tst_der: bytes) -> Dict[str, Any]:
        tag, body, _, _ = _read_der_tlv(tst_der, 0)
        if tag != 0x30:
            raise ValueError("TSTInfo не є ASN.1 SEQUENCE")
        fields = _iter_der(body)
        version = int.from_bytes(fields[0][1], "big")
        policy_oid = _decode_der_oid(fields[1][1])
        imprint_fields = _iter_der(fields[2][1])
        hashed_message = imprint_fields[1][1]
        serial_number = int.from_bytes(fields[3][1], "big")
        gen_time_raw = fields[4][1].decode("ascii")
        dt = datetime.datetime.strptime(gen_time_raw, "%Y%m%d%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
        return {
            "version": version,
            "policy": policy_oid,
            "imprint_hex": hashed_message.hex(),
            "serial_number": serial_number,
            "gen_time_iso": dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "gen_time_dt": dt,
        }

    def create_timestamp_token(
        self,
        data_or_hash: bytes | str
    ) -> Tuple[str, datetime.datetime, int]:
        """Формує ASN.1 DER CMS SignedData TimeStampToken (RFC 3161), закодований у Base64."""
        imprint_digest = self._normalize_imprint_bytes(data_or_hash)
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        serial_number = secrets.randbits(63) | 1

        tst_info_der = self._encode_tst_info_der(imprint_digest, serial_number, now)

        cms_der = (
            pkcs7.PKCS7SignatureBuilder()
            .set_data(tst_info_der)
            .add_signer(self.tsa_cert, self.tsa_key, hashes.SHA256())
            .sign(
                serialization.Encoding.DER,
                [pkcs7.PKCS7Options.Binary, pkcs7.PKCS7Options.NoCapabilities]
            )
        )

        token_b64 = base64.b64encode(cms_der).decode("ascii")
        return token_b64, now, serial_number

    def verify_timestamp_token(
        self,
        token_b64: str,
        data_or_hash: bytes | str
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """Верифікує ASN.1 DER CMS TimeStampToken (RFC 3161), сертифікат TSA та відбиток даних."""
        try:
            cms_der = base64.b64decode(token_b64.encode("ascii"))
            certs = pkcs7.load_der_pkcs7_certificates(cms_der)
            if not certs:
                return False, "У контейнері TimeStampToken відсутній сертифікат X.509 служби TSA.", {}
            tsa_cert_obj = certs[0]
            cert_pem = tsa_cert_obj.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        except Exception as e:
            return False, f"Помилка декодування ASN.1 DER структури TimeStampToken: {e}", {}

        is_cert_valid, cert_reason, _ = self.ca.validate_certificate(cert_pem)
        if not is_cert_valid:
            return False, f"Сертифікат служби часу (TSA) недійсний: {cert_reason}", {}

        try:
            eku = tsa_cert_obj.extensions.get_extension_for_oid(x509.ExtensionOID.EXTENDED_KEY_USAGE).value
            if ExtendedKeyUsageOID.TIME_STAMPING not in eku:
                return False, "Сертифікат TSA не містить розширення id-kp-timeStamping!", {}
        except Exception:
            return False, "Відсутнє розширення ExtendedKeyUsage у сертифікаті TSA!", {}

        try:
            _, ci_val, _, _ = _read_der_tlv(cms_der, 0)
            ci_kids = _iter_der(ci_val)
            _, sd_val, _, _ = _read_der_tlv(ci_kids[1][1], 0)
            sd_kids = _iter_der(sd_val)

            eci_kids = _iter_der(sd_kids[2][1])
            _, tst_info_der, _, _ = _read_der_tlv(eci_kids[1][1], 0)

            si_set_kids = _iter_der(sd_kids[-1][1])
            si_kids = _iter_der(si_set_kids[0][1])
            signed_attrs = next(x for x in si_kids if x[0] == 0xA0)
            sig_oct = si_kids[-1][1]

            # Перевірка атрибута messageDigest (OID 1.2.840.113549.1.9.4) усередині SignedAttributes
            expected_tst_digest = hashlib.sha256(tst_info_der).digest()
            found_msg_digest = None
            for _, attr_val, _ in _iter_der(signed_attrs[1]):
                attr_parts = _iter_der(attr_val)
                if len(attr_parts) >= 2 and _decode_der_oid(attr_parts[0][1]) == self.MSG_DIGEST_ATTR_OID:
                    set_items = _iter_der(attr_parts[1][1])
                    if set_items:
                        found_msg_digest = set_items[0][1]
                        break

            if found_msg_digest != expected_tst_digest:
                return False, "Невідповідність атрибута messageDigest вмісту структури TSTInfo!", {}

            attrs_as_set = b"\x31" + signed_attrs[2][1:]
            tsa_cert_obj.public_key().verify(
                sig_oct,
                attrs_as_set,
                padding.PKCS1v15(),
                hashes.SHA256()
            )

            tst_parsed = self._decode_tst_info_der(tst_info_der)
        except InvalidSignature:
            return False, "Недійсний криптографічний підпис CMS служби TSA!", {}
        except Exception as e:
            return False, f"Помилка розбору ASN.1 DER TSTInfo: {e}", {}

        expected_imprint_hex = self._normalize_imprint_bytes(data_or_hash).hex()
        actual_imprint_hex = tst_parsed["imprint_hex"]
        if expected_imprint_hex != actual_imprint_hex:
            return (
                False,
                f"Невідповідність відбитка у TimeStampToken ({actual_imprint_hex[:16]}... != {expected_imprint_hex[:16]}...)!",
                {}
            )

        details = {
            "timestamp": tst_parsed["gen_time_iso"],
            "timestamp_dt": tst_parsed["gen_time_dt"],
            "serial_number": tst_parsed["serial_number"],
            "policy": tst_parsed["policy"],
            "imprint": actual_imprint_hex,
        }
        return True, "ASN.1 DER TimeStampToken (RFC 3161) валідний та завірений службою TSA.", details


_tsa_instance: Optional[TimeStampingAuthority] = None


def get_tsa() -> TimeStampingAuthority:
    global _tsa_instance
    if _tsa_instance is None:
        _tsa_instance = TimeStampingAuthority()
    return _tsa_instance
