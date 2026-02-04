# secure_client.py
"""
Консольный клиент безопасного чата:
- TLS 1.3
- AES-GCM + SHA3-256 (через crypto_utils)
- Первое сообщение = никнейм
"""

import socket
import ssl
import threading

from crypto_utils_gost import encrypt_payload, decrypt_payload

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 8443


def receive_loop(tls_conn, aes_key: bytes):
    """
    Поток приёма сообщений от сервера.
    """
    while True:
        try:
            msg = decrypt_payload(tls_conn, aes_key)
        except Exception as e:
            print(f"\n[!] Соединение закрыто или ошибка при приёме: {e}")
            break
        print(f"\n{msg}\n> ", end="", flush=True)


def main():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3

    context.load_verify_locations("cert.pem")
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED

    with socket.create_connection((SERVER_HOST, SERVER_PORT)) as sock:
        with context.wrap_socket(sock, server_hostname="localhost") as tls_conn:
            print(f"[*] Подключено к серверу {SERVER_HOST}:{SERVER_PORT} по TLS 1.3")

            # Получаем AES-ключ (32 байта)
            aes_key = tls_conn.recv(32)
            if len(aes_key) != 32:
                raise RuntimeError("Не удалось получить корректный AES-ключ.")

            print("[+] Получен AES-ключ.")

            # Вводим имя пользователя
            name = input("Введите ваше имя (никнейм): ").strip()
            if not name:
                name = "Аноним"

            # Отправляем имя как первое сообщение
            tls_conn.sendall(encrypt_payload(name, aes_key))

            print("Теперь вы в общем чате. Команда для выхода: /exit")
            print("> ", end="", flush=True)

            # Запуск потока приёма сообщений
            recv_thread = threading.Thread(target=receive_loop, args=(tls_conn, aes_key), daemon=True)
            recv_thread.start()

            # Основной цикл ввода
            while True:
                text = input("> ")
                if text.strip().lower() in ("/exit", "/quit"):
                    tls_conn.sendall(encrypt_payload(text, aes_key))
                    break

                data = encrypt_payload(text, aes_key)
                tls_conn.sendall(data)

            print("[*] Клиент завершает работу.")


if __name__ == "__main__":
    main()
