# secure_server.py
"""
TLS 1.3 сервер личных чатов с E2EE.

Главное:
- Для E2EE сервер хранит только cipher (шифротекст).
- Отправителю возвращается plaintext (для удобного отображения в его окне).
- Получатель получает cipher и расшифровывает у себя приватным ключом.
- Публичные ключи пользователей хранятся в БД и раздаются клиентам без подмены.
"""

import os
import ssl
import json
import socket
import hashlib
import threading
from typing import Dict, Tuple

import psycopg2
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_utils_gost import generate_aes_key, encrypt_payload, decrypt_payload

HOST = "0.0.0.0"
PORT = 8443

DB_CONFIG = {
    "dbname": "securechat_db",
    "user": "secure_user",
    "password": "StrongPass123",
    "host": "localhost",
    "port": 5432,
}

PHONE_ENC_KEY = b"0123456789ABCDEF0123456789ABCDEF"  # AES-256


# ============================================================
# DB INIT
# ============================================================

def get_db_connection():
    conn = psycopg2.connect(**DB_CONFIG)
    conn.autocommit = True
    return conn


db_conn = get_db_connection()


def init_db():
    with db_conn.cursor() as cur:

        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                phone_nonce BYTEA NOT NULL,
                phone_encrypted BYTEA NOT NULL,
                phone_hash TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                public_key TEXT
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id SERIAL PRIMARY KEY,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                type TEXT NOT NULL,
                content JSONB NOT NULL,
                created_at TIMESTAMP NOT NULL DEFAULT NOW(),
                delivered BOOLEAN NOT NULL DEFAULT TRUE,
                read_at TIMESTAMP NULL,
                edited_at TIMESTAMP NULL,
                deleted BOOLEAN NOT NULL DEFAULT FALSE
            )
        """)


# ============================================================
# PASSWORD, PHONE
# ============================================================

def hash_password(password: str, salt: bytes) -> str:
    h = hashlib.sha3_256()
    h.update(password.encode() + salt)
    return h.hexdigest()


def encrypt_phone(phone: str):
    aes = AESGCM(PHONE_ENC_KEY)
    nonce = os.urandom(12)
    cipher = aes.encrypt(nonce, phone.encode(), None)
    return nonce, cipher


# ============================================================
# REGISTER / LOGIN / PUBLIC KEY
# ============================================================

def register_user(username: str, password: str, phone: str):
    phone_hash = hashlib.sha3_256(phone.encode()).hexdigest()

    with db_conn.cursor() as cur:
        cur.execute("SELECT 1 FROM users WHERE phone_hash=%s", (phone_hash,))
        if cur.fetchone():
            return False, "Этот номер телефона уже зарегистрирован."

    salt = os.urandom(16)
    pwd_hash = hash_password(password, salt)
    nonce, cipher = encrypt_phone(phone)

    try:
        with db_conn.cursor() as cur:
            cur.execute("""
                INSERT INTO users (username, phone_nonce, phone_encrypted,
                                   phone_hash, password_hash, salt)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (username, nonce, cipher, phone_hash, pwd_hash, salt.hex()))
    except Exception as e:
        return False, f"Ошибка БД: {e}"

    return True, "Регистрация прошла успешно."


def verify_user(phone: str, password: str):
    phone_hash = hashlib.sha3_256(phone.encode()).hexdigest()

    with db_conn.cursor() as cur:
        cur.execute(
            "SELECT username, password_hash, salt FROM users WHERE phone_hash=%s",
            (phone_hash,)
        )
        row = cur.fetchone()

    if not row:
        return False, "Пользователь с таким телефоном не найден."

    username, pwd_hash, salthex = row

    if hash_password(password, bytes.fromhex(salthex)) != pwd_hash:
        return False, "Неверный пароль."

    return True, username


def set_user_public_key(username: str, public_key: str):
    with db_conn.cursor() as cur:
        cur.execute("UPDATE users SET public_key=%s WHERE username=%s", (public_key, username))


# ============================================================
# MESSAGE STORAGE
# ============================================================

def save_message(sender, recipient, msg_type, content):
    with db_conn.cursor() as cur:
        cur.execute("""
            INSERT INTO messages (sender, recipient, type, content)
            VALUES (%s, %s, %s, %s)
            RETURNING id, created_at, delivered, read_at, edited_at, deleted
        """, (sender, recipient, msg_type, json.dumps(content)))
        row = cur.fetchone()

    msg_id, created_at, delivered, read_at, edited_at, deleted = row

    return {
        "id": msg_id,
        "created_at": created_at.isoformat(" ", "seconds"),
        "delivered": delivered,
        "read": read_at is not None,
        "edited": edited_at is not None,
        "deleted": deleted,
    }


def load_private_history(u1, u2, limit=200):
    with db_conn.cursor() as cur:
        cur.execute("""
            SELECT id, sender, recipient, type, content,
                   created_at, delivered, read_at, edited_at, deleted
            FROM messages
            WHERE (sender=%s AND recipient=%s) OR (sender=%s AND recipient=%s)
            ORDER BY id ASC LIMIT %s
        """, (u1, u2, u2, u1, limit))

        rows = cur.fetchall()

    msgs = []
    for r in rows:
        msg_id, sender, recipient, msg_type, content_json, created_at, delivered, read_at, edited_at, deleted = r

        content = content_json if isinstance(content_json, dict) else json.loads(content_json)

        base = {
            "id": msg_id,
            "type": msg_type,
            "from": sender,
            "to": recipient,
            "created_at": created_at.isoformat(" ", "seconds"),
            "delivered": delivered,
            "read": read_at is not None,
            "edited": edited_at is not None,
            "deleted": deleted,
        }

        if msg_type == "text":
            if content.get("e2ee"):
                base["cipher"] = content.get("cipher")
                base["e2ee"] = True
            else:
                base["text"] = content.get("text", "")
        else:
            base["filename"] = content["filename"]
            base["data"] = content["data"]

        msgs.append(base)

    return msgs


def mark_messages_read(reader, other):
    with db_conn.cursor() as cur:
        cur.execute("""
            UPDATE messages SET read_at=NOW()
            WHERE sender=%s AND recipient=%s AND read_at IS NULL
            RETURNING id
        """, (other, reader))
        return [row[0] for row in cur.fetchall()]


# ============================================================
# ONLINE + USERS LIST
# ============================================================

def get_all_users_with_keys():
    """
    Возвращает всех пользователей и их публичные ключи из БД (без подмены).
    public_key может быть None, если пользователь ещё не отправлял ключ.
    """
    with db_conn.cursor() as cur:
        cur.execute("SELECT username, public_key FROM users ORDER BY username")
        rows = cur.fetchall()

    return [{"username": u, "public_key": k} for (u, k) in rows]


def send_all_users_list(conn, key):
    payload = {"type": "users_list", "users": get_all_users_with_keys()}
    conn.sendall(encrypt_payload(payload, key))


clients: Dict[ssl.SSLSocket, Tuple[bytes, str]] = {}
clients_lock = threading.Lock()


def send_online_list():
    with clients_lock:
        online_users = [u for (_, u) in clients.values()]

    payload = {"type": "online", "users": online_users}

    with clients_lock:
        for conn, (key, _) in list(clients.items()):
            try:
                conn.sendall(encrypt_payload(payload, key))
            except Exception:
                clients.pop(conn, None)


def broadcast_users_list():
    """
    Рассылаем обновлённый список пользователей/ключей всем подключенным клиентам.
    """
    payload = {"type": "users_list", "users": get_all_users_with_keys()}
    with clients_lock:
        for conn, (key, _) in list(clients.items()):
            try:
                conn.sendall(encrypt_payload(payload, key))
            except Exception:
                clients.pop(conn, None)


# ============================================================
# MAIN CHAT LOGIC
# ============================================================

def handle_chat(conn, addr, username):
    aes_key = generate_aes_key()
    conn.sendall(aes_key)

    with clients_lock:
        clients[conn] = (aes_key, username)

    send_online_list()
    send_all_users_list(conn, aes_key)

    try:
        while True:
            payload = decrypt_payload(conn, aes_key)
            if not isinstance(payload, dict):
                continue

            ptype = payload.get("type")

            # ---------------- PUBLIC KEY ----------------
            if ptype == "set_public_key":
                pub = payload.get("public_key")
                if isinstance(pub, str) and pub.strip():
                    set_user_public_key(username, pub)
                # Рассылаем всем, чтобы у всех были актуальные ключи
                broadcast_users_list()
                continue

            # ---------------- HISTORY ----------------
            if ptype == "load_history":
                other = payload["with"]
                msgs = load_private_history(username, other)
                conn.sendall(encrypt_payload({
                    "type": "history",
                    "with": other,
                    "messages": msgs
                }, aes_key))
                continue

            # ---------------- TYPING ----------------
            if ptype == "typing":
                to = payload["to"]
                notify = {"type": "typing", "from": username, "status": payload["status"]}

                with clients_lock:
                    for c, (k, u) in list(clients.items()):
                        if u == to:
                            c.sendall(encrypt_payload(notify, k))
                continue

            # ---------------- READ RECEIPT ----------------
            if ptype == "read":
                other = payload["with"]
                ids = mark_messages_read(username, other)
                notify = {"type": "read", "from": username, "msg_ids": ids}

                with clients_lock:
                    for c, (k, u) in list(clients.items()):
                        if u == other:
                            c.sendall(encrypt_payload(notify, k))
                continue

            # ---------------- TEXT MESSAGE ----------------
            if ptype == "text":
                to = payload["to"]
                plaintext = payload.get("text")
                cipher = payload.get("cipher")
                e2ee = bool(payload.get("e2ee", False))

                # SAVE
                if e2ee:
                    content = {"cipher": cipher, "e2ee": True}
                else:
                    content = {"text": plaintext, "e2ee": False}

                meta = save_message(username, to, "text", content)

                # MESSAGE FOR RECEIVER
                receiver_msg = {
                    "type": "text",
                    "id": meta["id"],
                    "from": username,
                    "to": to,
                    "e2ee": e2ee,
                    **meta
                }

                if e2ee:
                    receiver_msg["cipher"] = cipher
                else:
                    receiver_msg["text"] = plaintext

                # MESSAGE FOR SENDER (удобное отображение)
                sender_msg = {
                    "type": "text",
                    "id": meta["id"],
                    "from": username,
                    "to": to,
                    "e2ee": False,
                    "text": plaintext,
                    **meta
                }

                # SEND TO RECEIVER
                with clients_lock:
                    for c, (k, u) in list(clients.items()):
                        if u == to:
                            c.sendall(encrypt_payload(receiver_msg, k))

                # SEND BACK TO SENDER
                conn.sendall(encrypt_payload(sender_msg, aes_key))
                continue

            # ---------------- FILE ----------------
            if ptype == "file":
                to = payload["to"]
                filename = payload["filename"]
                data = payload["data"]

                meta = save_message(username, to, "file", {"filename": filename, "data": data})

                full = {
                    "type": "file",
                    "id": meta["id"],
                    "from": username,
                    "to": to,
                    "filename": filename,
                    "data": data,
                    **meta
                }

                with clients_lock:
                    for c, (k, u) in list(clients.items()):
                        if u == to:
                            c.sendall(encrypt_payload(full, k))

                conn.sendall(encrypt_payload(full, aes_key))
                continue

    except Exception as e:
        print(f"[!] Ошибка: {e}")

    finally:
        print(f"[-] {username} отключился")
        with clients_lock:
            clients.pop(conn, None)
        send_online_list()
        try:
            conn.close()
        except Exception:
            pass


# ============================================================
# LOGIN HANDLER
# ============================================================

def recv_json_line(sock):
    buf = b""
    while b"\n" not in buf:
        part = sock.recv(4096)
        if not part:
            raise ConnectionError("closed.")
        buf += part
    line, _, _ = buf.partition(b"\n")
    return json.loads(line.decode())


def send_json_line(sock, obj):
    sock.sendall((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))


def handle_client(conn, addr):
    try:
        req = recv_json_line(conn)
        action = req.get("action")

        if action == "register":
            ok, msg = register_user(
                req.get("username", ""),
                req.get("password", ""),
                req.get("phone", "")
            )
            send_json_line(conn, {"status": "ok" if ok else "error", "message": msg})
            return

        if action == "login":
            ok, result = verify_user(req.get("phone", ""), req.get("password", ""))
            if not ok:
                send_json_line(conn, {"status": "error", "message": result})
                return

            send_json_line(conn, {"status": "ok", "username": result})
            handle_chat(conn, addr, result)
            return

    except Exception as e:
        print("[!] Login error:", e)

    finally:
        try:
            conn.close()
        except Exception:
            pass


# ============================================================
# MAIN SERVER
# ============================================================

def main():
    init_db()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("cert.pem", "key.pem")
    context.minimum_version = ssl.TLSVersion.TLSv1_3

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(5)
        print(f"[*] Сервер запущен на {HOST}:{PORT}")

        while True:
            client_sock, addr = s.accept()
            try:
                tls_conn = context.wrap_socket(client_sock, server_side=True)
            except Exception:
                client_sock.close()
                continue

            threading.Thread(target=handle_client, args=(tls_conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
