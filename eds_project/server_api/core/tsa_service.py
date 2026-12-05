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
    """Служба позначок часу TSA з формуванням ASN.1 DER CMS TimeStampToken (RFC 3161 / RFC 5816)."""

    TSA_POLICY_OID = "1.3.6.1.4.1.58557.1.1"
    ID_SIGNED_DATA_OID = "1.2.840.113549.1.7.2"
    ID_CT_TSTINFO_OID = "1.2.840.113549.1.9.16.1.4"
    SHA256_OID = "2.16.840.1.101.3.4.2.1"
    RSA_SHA256_OID = "1.2.840.113549.1.1.11"
    CONTENT_TYPE_ATTR_OID = "1.2.840.113549.1.9.3"
    MSG_DIGEST_ATTR_OID = "1.2.840.113549.1.9.4"
    SIGNING_CERT_ATTR_OID = "1.2.840.113549.1.9.16.2.12"
    SIGNING_CERT_V2_ATTR_OID = "1.2.840.113549.1.9.16.2.47"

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

    def _has_rfc3161_critical_eku(self, cert_obj: x509.Certificate) -> bool:
        try:
            ext = cert_obj.extensions.get_extension_for_oid(x509.ExtensionOID.EXTENDED_KEY_USAGE)
            ku = cert_obj.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE).value
            return (
                bool(ext.critical)
                and list(ext.value) == [ExtendedKeyUsageOID.TIME_STAMPING]
                and not ku.key_encipherment
            )
        except Exception:
            return False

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

            is_valid_ca, _, _ = self.ca.validate_certificate(self.tsa_cert_pem)
            if not is_valid_ca or not self._has_rfc3161_critical_eku(self.tsa_cert):
                self._issue_tsa_cert_for_existing_key()
        else:
            self._generate_tsa_credentials()

    def _issue_tsa_cert_for_existing_key(self):
        pub_pem = self.tsa_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        cert_pem, _, _ = self.ca.issue_user_certificate(
            username="EDS Official Time-Stamping Authority",
            public_key_pem=pub_pem,
            days_valid=1825,
            organization="EDS Document Management TSA Service",
            extended_key_usages=[ExtendedKeyUsageOID.TIME_STAMPING],
            eku_critical=True
        )
        self.tsa_cert_pem = cert_pem
        self.tsa_cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
        with open(self.tsa_cert_path, "wb") as f:
            f.write(cert_pem.encode("utf-8"))

    def _generate_tsa_credentials(self):
        self.tsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._save_encrypted_tsa_key()
        self._issue_tsa_cert_for_existing_key()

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

    def _build_rfc3161_cms_der(self, tst_info_der: bytes) -> bytes:
        """
        Формує стандартний CMS SignedData (RFC 5652 / RFC 3161 / RFC 5816) із:
        - CMSVersion = 3
        - eContentType = id-ct-TSTInfo (1.2.840.113549.1.9.16.1.4)
        - атрибутами contentType, messageDigest, signingCertificate та signingCertificateV2.
        """
        tsa_cert_der = self.tsa_cert.public_bytes(serialization.Encoding.DER)
        cert_sha1 = hashlib.sha1(tsa_cert_der).digest()
        cert_sha256 = hashlib.sha256(tsa_cert_der).digest()
        tst_digest = hashlib.sha256(tst_info_der).digest()

        issuer_der = self.tsa_cert.issuer.public_bytes()
        general_names = _der_tlv(0x30, _der_tlv(0xA4, issuer_der))
        issuer_serial = _der_tlv(0x30, general_names + _der_int(self.tsa_cert.serial_number))

        ess_cert_id_v1 = _der_tlv(0x30, _der_tlv(0x04, cert_sha1) + issuer_serial)
        signing_cert_v1 = _der_tlv(0x30, _der_tlv(0x30, ess_cert_id_v1))

        ess_cert_id_v2 = _der_tlv(0x30, _der_tlv(0x04, cert_sha256) + issuer_serial)
        signing_cert_v2 = _der_tlv(0x30, _der_tlv(0x30, ess_cert_id_v2))

        attr_ct = _der_tlv(0x30, _der_oid(self.CONTENT_TYPE_ATTR_OID) + _der_tlv(0x31, _der_oid(self.ID_CT_TSTINFO_OID)))
        attr_md = _der_tlv(0x30, _der_oid(self.MSG_DIGEST_ATTR_OID) + _der_tlv(0x31, _der_tlv(0x04, tst_digest)))
        attr_sc1 = _der_tlv(0x30, _der_oid(self.SIGNING_CERT_ATTR_OID) + _der_tlv(0x31, signing_cert_v1))
        attr_sc2 = _der_tlv(0x30, _der_oid(self.SIGNING_CERT_V2_ATTR_OID) + _der_tlv(0x31, signing_cert_v2))

        sorted_attrs = sorted([attr_ct, attr_md, attr_sc1, attr_sc2])
        attrs_body = b"".join(sorted_attrs)
        attrs_set_der = _der_tlv(0x31, attrs_body)
        signed_attrs_implicit = _der_tlv(0xA0, attrs_body)

        signature_bytes = self.tsa_key.sign(attrs_set_der, padding.PKCS1v15(), hashes.SHA256())

        alg_sha256 = _der_tlv(0x30, _der_oid(self.SHA256_OID) + _der_tlv(0x05, b""))
        alg_rsa_sha256 = _der_tlv(0x30, _der_oid(self.RSA_SHA256_OID) + _der_tlv(0x05, b""))
        sid = _der_tlv(0x30, issuer_der + _der_int(self.tsa_cert.serial_number))

        signer_info = _der_tlv(
            0x30,
            _der_int(1)
            + sid
            + alg_sha256
            + signed_attrs_implicit
            + alg_rsa_sha256
            + _der_tlv(0x04, signature_bytes)
        )

        encap_content_info = _der_tlv(
            0x30,
            _der_oid(self.ID_CT_TSTINFO_OID) + _der_tlv(0xA0, _der_tlv(0x04, tst_info_der))
        )

        signed_data = _der_tlv(
            0x30,
            _der_int(3)
            + _der_tlv(0x31, alg_sha256)
            + encap_content_info
            + _der_tlv(0xA0, tsa_cert_der)
            + _der_tlv(0x31, signer_info)
        )

        return _der_tlv(
            0x30,
            _der_oid(self.ID_SIGNED_DATA_OID) + _der_tlv(0xA0, signed_data)
        )

    def create_timestamp_token(
        self,
        data_or_hash: bytes | str
    ) -> Tuple[str, datetime.datetime, int]:
        """Формує ASN.1 DER CMS SignedData TimeStampToken (RFC 3161), закодований у Base64."""
        imprint_digest = self._normalize_imprint_bytes(data_or_hash)
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        serial_number = secrets.randbits(63) | 1

        tst_info_der = self._encode_tst_info_der(imprint_digest, serial_number, now)
        cms_der = self._build_rfc3161_cms_der(tst_info_der)

        token_b64 = base64.b64encode(cms_der).decode("ascii")
        return token_b64, now, serial_number

    @staticmethod
    def _extract_ess_cert_hash(attr_set_bytes: bytes) -> Optional[bytes]:
        set_items = _iter_der(attr_set_bytes)
        if not set_items:
            return None
        sc_seq = _iter_der(set_items[0][1])
        if not sc_seq:
            return None
        certs_seq = _iter_der(sc_seq[0][1])
        if not certs_seq:
            return None
        ess_fields = _iter_der(certs_seq[0][1])
        for tag, val, _ in ess_fields:
            if tag == 0x04:
                return val
        return None

    def verify_timestamp_token(
        self,
        token_b64: str,
        data_or_hash: bytes | str
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """Верифікує ASN.1 DER CMS TimeStampToken (RFC 3161 / RFC 5816), сертифікат TSA та відбиток даних."""
        try:
            cms_der = base64.b64decode(token_b64.encode("ascii"))
            ci_tag, ci_val, _, _ = _read_der_tlv(cms_der, 0)
            if ci_tag != 0x30:
                return False, "TimeStampToken не є коректною структурою ContentInfo.", {}
            ci_kids = _iter_der(ci_val)
            if len(ci_kids) < 2 or _decode_der_oid(ci_kids[0][1]) != self.ID_SIGNED_DATA_OID:
                return False, "Контейнер не є CMS SignedData (1.2.840.113549.1.7.2).", {}

            _, sd_val, _, _ = _read_der_tlv(ci_kids[1][1], 0)
            sd_kids = _iter_der(sd_val)

            eci_kids = _iter_der(sd_kids[2][1])
            econtent_oid = _decode_der_oid(eci_kids[0][1])
            if econtent_oid != self.ID_CT_TSTINFO_OID:
                return (
                    False,
                    f"Невірний eContentType ({econtent_oid}): стандарт RFC 3161 вимагає id-ct-TSTInfo ({self.ID_CT_TSTINFO_OID})!",
                    {}
                )
            _, tst_info_der, _, _ = _read_der_tlv(eci_kids[1][1], 0)

            certs_field = next((x for x in sd_kids if x[0] == 0xA0), None)
            if certs_field is None or not certs_field[1]:
                return False, "У контейнері TimeStampToken відсутній сертифікат X.509 служби TSA.", {}
            cert_items = _iter_der(certs_field[1])
            tsa_cert_der = cert_items[0][2]
            tsa_cert_obj = x509.load_der_x509_certificate(tsa_cert_der)
            cert_pem = tsa_cert_obj.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        except Exception as e:
            return False, f"Помилка декодування ASN.1 DER структури TimeStampToken: {e}", {}

        is_cert_valid, cert_reason, _ = self.ca.validate_certificate(cert_pem)
        if not is_cert_valid:
            return False, f"Сертифікат служби часу (TSA) недійсний: {cert_reason}", {}

        try:
            eku_ext = tsa_cert_obj.extensions.get_extension_for_oid(x509.ExtensionOID.EXTENDED_KEY_USAGE)
            if not eku_ext.critical or list(eku_ext.value) != [ExtendedKeyUsageOID.TIME_STAMPING]:
                return False, "Сертифікат TSA повинен мати критичне розширення ExtendedKeyUsage = id-kp-timeStamping (RFC 3161 п. 2.3)!", {}
        except Exception:
            return False, "Відсутнє розширення ExtendedKeyUsage у сертифікаті TSA!", {}

        try:
            si_set_kids = _iter_der(sd_kids[-1][1])
            si_kids = _iter_der(si_set_kids[0][1])
            signed_attrs = next(x for x in si_kids if x[0] == 0xA0)
            sig_oct = si_kids[-1][1]

            expected_tst_digest = hashlib.sha256(tst_info_der).digest()
            found_content_type = None
            found_msg_digest = None
            signing_cert_ok = False

            for _, attr_val, _ in _iter_der(signed_attrs[1]):
                attr_parts = _iter_der(attr_val)
                if len(attr_parts) < 2:
                    continue
                attr_oid = _decode_der_oid(attr_parts[0][1])
                if attr_oid == self.CONTENT_TYPE_ATTR_OID:
                    set_items = _iter_der(attr_parts[1][1])
                    if set_items:
                        found_content_type = _decode_der_oid(set_items[0][1])
                elif attr_oid == self.MSG_DIGEST_ATTR_OID:
                    set_items = _iter_der(attr_parts[1][1])
                    if set_items:
                        found_msg_digest = set_items[0][1]
                elif attr_oid == self.SIGNING_CERT_V2_ATTR_OID:
                    ess_hash = self._extract_ess_cert_hash(attr_parts[1][1])
                    if ess_hash == hashlib.sha256(tsa_cert_der).digest():
                        signing_cert_ok = True
                elif attr_oid == self.SIGNING_CERT_ATTR_OID:
                    ess_hash = self._extract_ess_cert_hash(attr_parts[1][1])
                    if ess_hash == hashlib.sha1(tsa_cert_der).digest():
                        signing_cert_ok = True

            if found_content_type != self.ID_CT_TSTINFO_OID:
                return False, "Підписаний атрибут contentType не відповідає id-ct-TSTInfo!", {}
            if found_msg_digest != expected_tst_digest:
                return False, "Невідповідність атрибута messageDigest вмісту структури TSTInfo!", {}
            if not signing_cert_ok:
                return False, "Відсутній або невалідний атрибут signingCertificate / signingCertificateV2 (RFC 3161 / RFC 5816)!", {}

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
