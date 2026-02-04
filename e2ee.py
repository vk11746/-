# e2ee_rsa_gost.py
"""
E2EE (сквозное шифрование) в гибридной схеме:
- RSA (OAEP + SHA-256) используется ТОЛЬКО для "обёртки" (передачи) сеансового ключа
- Контент сообщения шифруется ГОСТ 34.12-2015 "Кузнечик" (CTR-подобный режим)
- Целостность обеспечивается MAC: Стрибог-256(iv || ciphertext)

Формат, который возвращает encrypt_for():
base64( utf8_json_wrapper )

wrapper = {
  "alg": "KUZNECHIK-CTR+STREEBOG256+RSA-OAEP-SHA256",
  "iv": "...",            # base64(16 bytes)
  "ciphertext": "...",    # base64(bytes)
  "mac": "...",           # base64(32 bytes)
  "wrapped_key": "..."    # base64(RSA(peer_pub).encrypt(session_key_32))
}
"""

import os
import json
import base64
import importlib

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes

KEYS_DIR = "keys"


# --- gostcrypto helpers (без жёсткой привязки к API конкретной версии) ---

def _require_gostcrypto():
    try:
        import gostcrypto  # noqa: F401
    except Exception:
        raise RuntimeError(
            "Не найдена библиотека gostcrypto. Установи: pip install gostcrypto"
        )


def _streebog_digest_512(data: bytes) -> bytes:
    """
    Возвращает 64 байта (Стрибог-512) через gostcrypto.
    Для 256 берём правую половину.
    """
    _require_gostcrypto()

    module_candidates = [
        "gostcrypto.gosthash.gost_34_11_2012",
        "gostcrypto.gosthash.gost34112012",
        "gostcrypto.gosthash.gost3411_2012",
        "gostcrypto.gosthash",
    ]

    last_err = None
    for modname in module_candidates:
        try:
            m = importlib.import_module(modname)

            for cname in ("GOST34112012", "GOST3411_2012", "Streebog", "streebog"):
                cls = getattr(m, cname, None)
                if cls is None:
                    continue
                try:
                    h = cls(data).digest()
                    if isinstance(h, (bytes, bytearray)) and len(h) == 64:
                        return bytes(h)
                except Exception as e:
                    last_err = e

            new_fn = getattr(m, "new", None)
            if callable(new_fn):
                for alg in ("streebog512", "streebog", "GOST34112012-512"):
                    try:
                        h = new_fn(alg, data).digest()
                        if isinstance(h, (bytes, bytearray)) and len(h) == 64:
                            return bytes(h)
                    except Exception as e:
                        last_err = e

        except Exception as e:
            last_err = e

    raise RuntimeError(
        f"Не удалось получить Стрибог-512 из gostcrypto (API отличается). Последняя ошибка: {last_err}"
    )


def _streebog256(data: bytes) -> bytes:
    h512 = _streebog_digest_512(data)
    return h512[32:]


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _inc_counter(counter16: bytes) -> bytes:
    v = int.from_bytes(counter16, "big")
    v = (v + 1) % (1 << 128)
    return v.to_bytes(16, "big")


def _kuznechik_encrypt_block(key32: bytes, block16: bytes) -> bytes:
    """
    Шифрование одного 16-байтного блока Кузнечиком через gostcrypto.
    """
    _require_gostcrypto()

    if len(key32) != 32:
        raise ValueError("Ключ Кузнечика должен быть 32 байта.")
    if len(block16) != 16:
        raise ValueError("IV/счётчик должен быть 16 байт.")

    module_candidates = [
        "gostcrypto.gostcipher.gost_34_12_2015",
        "gostcrypto.gostcipher.gost3412",
        "gostcrypto.gostcipher",
    ]

    last_err = None
    for modname in module_candidates:
        try:
            m = importlib.import_module(modname)

            for cname in ("GOST3412Kuznechik", "Kuznechik", "GOSTKuznechik"):
                cls = getattr(m, cname, None)
                if cls is None:
                    continue
                try:
                    c = cls(key32)
                    if hasattr(c, "encrypt"):
                        out = c.encrypt(block16)
                        if isinstance(out, (bytes, bytearray)) and len(out) == 16:
                            return bytes(out)
                    if hasattr(c, "encrypt_block"):
                        out = c.encrypt_block(block16)
                        if isinstance(out, (bytes, bytearray)) and len(out) == 16:
                            return bytes(out)
                except Exception as e:
                    last_err = e

        except Exception as e:
            last_err = e

    raise RuntimeError(
        f"Не удалось найти реализацию Кузнечика в gostcrypto (API отличается). Последняя ошибка: {last_err}"
    )


def _kuznechik_ctr_crypt(key: bytes, iv16: bytes, data: bytes) -> bytes:
    """
    CTR-подобное шифрование/расшифрование "Кузнечик" (симметрично).
    keystream_i = E_k(counter_i), counter начинается с iv16.
    """
    if len(key) != 32:
        raise ValueError("Ключ Кузнечика должен быть 32 байта.")
    if len(iv16) != 16:
        raise ValueError("IV/счётчик должен быть 16 байт.")

    out = bytearray()
    counter = iv16

    for off in range(0, len(data), 16):
        block = data[off: off + 16]
        gamma = _kuznechik_encrypt_block(key, counter)
        out.extend(_xor_bytes(block, gamma[:len(block)]))
        counter = _inc_counter(counter)

    return bytes(out)


class E2EE_RSA:
    """
    Сохраняем имя класса, чтобы не ломать остальной проект.
    Реализация — гибридная RSA + ГОСТ "Кузнечик" + "Стрибог".
    """

    def __init__(self, username: str):
        self.username = username
        os.makedirs(KEYS_DIR, exist_ok=True)

        self._priv_path = os.path.join(KEYS_DIR, f"{username}_rsa_private.pem")
        self._pub_path = os.path.join(KEYS_DIR, f"{username}_rsa_public.pem")

        self.private_key = None
        self.public_key = None

        self._load_or_create_keys()

    def _load_or_create_keys(self):
        if os.path.exists(self._priv_path) and os.path.exists(self._pub_path):
            with open(self._priv_path, "rb") as f:
                self.private_key = serialization.load_pem_private_key(
                    f.read(),
                    password=None,
                )
            with open(self._pub_path, "rb") as f:
                self.public_key = serialization.load_pem_public_key(f.read())
            return

        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        self.public_key = self.private_key.public_key()

        priv_bytes = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        with open(self._priv_path, "wb") as f:
            f.write(priv_bytes)
        with open(self._pub_path, "wb") as f:
            f.write(pub_bytes)

    def get_public_pem(self) -> str:
        pub_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return pub_bytes.decode("utf-8")

    def encrypt_for(self, plaintext: str, peer_public_pem: str) -> str:
        """
        Зашифровать текст для собеседника:
        - генерируем сеансовый ключ (32 байта) для Кузнечика
        - шифруем текст Кузнечиком (CTR)
        - считаем MAC Стрибог-256(iv||ciphertext)
        - ключ оборачиваем RSA-OAEP по публичному ключу собеседника
        """
        peer_key = serialization.load_pem_public_key(peer_public_pem.encode("utf-8"))

        session_key = os.urandom(32)
        iv = os.urandom(16)

        pt = plaintext.encode("utf-8")
        ct = _kuznechik_ctr_crypt(session_key, iv, pt)
        mac = _streebog256(iv + ct)

        wrapped_key = peer_key.encrypt(
            session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        wrapper = {
            "alg": "KUZNECHIK-CTR+STREEBOG256+RSA-OAEP-SHA256",
            "iv": base64.b64encode(iv).decode("ascii"),
            "ciphertext": base64.b64encode(ct).decode("ascii"),
            "mac": base64.b64encode(mac).decode("ascii"),
            "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
        }

        wrapper_bytes = json.dumps(wrapper, ensure_ascii=False).encode("utf-8")
        return base64.b64encode(wrapper_bytes).decode("ascii")

    def decrypt_from(self, cipher_b64: str) -> str:
        """
        Расшифровать:
        - base64 -> JSON wrapper
        - RSA приватным ключом раскрыть session_key
        - проверить MAC
        - расшифровать Кузнечиком
        """
        raw = base64.b64decode(cipher_b64.encode("ascii"))

        # Совместимость: если прилетела старая RSA-only строка (не JSON) — пробуем старый путь
        try:
            wrapper = json.loads(raw.decode("utf-8"))
        except Exception:
            plain_bytes = self.private_key.decrypt(
                raw,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            return plain_bytes.decode("utf-8")

        iv = base64.b64decode(wrapper["iv"])
        ct = base64.b64decode(wrapper["ciphertext"])
        recv_mac = base64.b64decode(wrapper["mac"])
        wrapped_key = base64.b64decode(wrapper["wrapped_key"])

        session_key = self.private_key.decrypt(
            wrapped_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        calc_mac = _streebog256(iv + ct)
        if calc_mac != recv_mac:
            raise ValueError("MAC mismatch — сообщение повреждено/подменено")

        pt = _kuznechik_ctr_crypt(session_key, iv, ct)
        return pt.decode("utf-8")
