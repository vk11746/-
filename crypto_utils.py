# crypto_utils_gost.py
"""
Модуль криптографии для системы безопасного обмена сообщениями.

Транспортный уровень (клиент <-> сервер) в проекте защищён TLS 1.3,
но дополнительно используется прикладное шифрование полезной нагрузки.

С 2026-01:
- симметричное шифрование: ГОСТ 34.12-2015 "Кузнечик" (CTR-подобный режим)
- контроль целостности: ГОСТ Р 34.11-2012 "Стрибог-256"
- кодирование base64 для передачи по сети

Требования:
    pip install gostcrypto
"""

import os
import json
import base64
import struct
import importlib


# --- gostcrypto loaders (без жёсткой привязки к API конкретной версии) ---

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
    Далее для 256 берём правую половину.
    """
    _require_gostcrypto()

    # В разных версиях gostcrypto модуль и класс могут называться по-разному,
    # поэтому делаем несколько попыток.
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

            # 1) Популярные имена классов
            for cname in ("GOST34112012", "GOST3411_2012", "Streebog", "streebog"):
                cls = getattr(m, cname, None)
                if cls is None:
                    continue
                try:
                    h = cls(data).digest()
                    # Некоторые реализации сразу дают 64 байта
                    if isinstance(h, (bytes, bytearray)) and len(h) == 64:
                        return bytes(h)
                except Exception as e:
                    last_err = e

            # 2) Иногда есть фабрика new(...)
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


def streebog256(data: bytes) -> bytes:
    """
    ГОСТ Р 34.11-2012 ("Стрибог") 256-bit hash.
    Берём правую половину от Стрибог-512 (64 байта -> последние 32 байта),
    как это обычно делается в реализациях.
    """
    h512 = _streebog_digest_512(data)
    return h512[32:]


def _kuznechik_encrypt_block(key32: bytes, block16: bytes) -> bytes:
    """
    Шифрование одного 16-байтного блока Кузнечиком через gostcrypto.
    Возвращает 16 байт.
    """
    _require_gostcrypto()

    if len(key32) != 32:
        raise ValueError("Ключ Кузнечика должен быть 32 байта (256 бит).")
    if len(block16) != 16:
        raise ValueError("Блок должен быть 16 байт.")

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
                    # разные варианты названий метода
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


# --- helper utils ---

def generate_aes_key() -> bytes:
    """
    Историческое имя функции.
    Раньше возвращала AES-256 ключ, теперь возвращает 32-байтный ключ
    для "Кузнечика" (также 256 бит).
    """
    return os.urandom(32)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _inc_counter(counter16: bytes) -> bytes:
    v = int.from_bytes(counter16, "big")
    v = (v + 1) % (1 << 128)
    return v.to_bytes(16, "big")


def kuznechik_ctr_crypt(key: bytes, iv16: bytes, data: bytes) -> bytes:
    """
    CTR-подобное шифрование/расшифрование "Кузнечик" (симметрично).
    keystream_i = E_k(counter_i), counter начинается с iv16.

    Важно: iv16 должен быть уникальным на ключ.
    """
    if len(key) != 32:
        raise ValueError("Ключ Кузнечика должен быть 32 байта (256 бит).")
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


def encrypt_payload(payload: dict, key: bytes) -> bytes:
    """
    Шифрует произвольный JSON-пакет (text/file/online_list/history).

    Формат:
      [4 байта длины][JSON wrapper]

    wrapper = {
      "iv": "...",
      "ciphertext": "...",
      "mac": "..."  # Стрибог-256(iv || ciphertext)
    }
    """
    json_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    iv = os.urandom(16)
    ciphertext = kuznechik_ctr_crypt(key, iv, json_bytes)

    mac = streebog256(iv + ciphertext)

    wrapper = {
        "iv": base64.b64encode(iv).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "mac": base64.b64encode(mac).decode("utf-8"),
    }

    wrapper_bytes = json.dumps(wrapper).encode("utf-8")
    length_prefix = struct.pack("!I", len(wrapper_bytes))
    return length_prefix + wrapper_bytes


def decrypt_payload(sock, key: bytes) -> dict:
    """
    Принимает и расшифровывает пакет.
    Возвращает Python dict (payload).
    """
    length_bytes = _recv_exact(sock, 4)
    if not length_bytes:
        raise ConnectionError("Соединение закрыто")

    (length,) = struct.unpack("!I", length_bytes)

    wrapper_bytes = _recv_exact(sock, length)
    wrapper = json.loads(wrapper_bytes.decode("utf-8"))

    iv = base64.b64decode(wrapper["iv"])
    ciphertext = base64.b64decode(wrapper["ciphertext"])
    recv_mac = base64.b64decode(wrapper["mac"])

    calc_mac = streebog256(iv + ciphertext)
    if calc_mac != recv_mac:
        raise ValueError("MAC mismatch — сообщение повреждено/подменено")

    json_bytes = kuznechik_ctr_crypt(key, iv, ciphertext)
    return json.loads(json_bytes.decode("utf-8"))


def _recv_exact(sock, size: int) -> bytes:
    """
    Читает ровно size байт из сокета.
    """
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            return b""
        buf += chunk
    return buf
