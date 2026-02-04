# secure_client_gui.py
import json
import os
import socket
import ssl
import sys
import threading
import subprocess

from e2ee_rsa_gost import E2EE_RSA
from PyQt6 import QtWidgets, QtCore, QtGui
from PyQt6.QtGui import QPixmap

from crypto_utils_gost import encrypt_payload, decrypt_payload

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 8443


# ---------------- TLS CLIENT SOCKET ----------------
def create_tls_client_socket():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations("cert.pem")
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED

    sock = socket.create_connection((SERVER_HOST, SERVER_PORT))
    return context.wrap_socket(sock, server_hostname="localhost")


# ---------------- JSON HELPERS (для login/register) ----------------
def send_json_line(conn, obj: dict):
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8") + b"\n"
    conn.sendall(data)


def recv_json_line(conn) -> dict:
    buf = b""
    while b"\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            raise ConnectionError("Соединение закрыто при чтении JSON.")
        buf += chunk
    line, _, _ = buf.partition(b"\n")
    return json.loads(line.decode("utf-8"))


# ======================================================
# ================ ВИДЖЕТ ОДНОГО СООБЩЕНИЯ =============
# ======================================================
class MessageWidget(QtWidgets.QWidget):
    """
    Один виджет сообщения:
    - текст
    - файл (с превью картинки + кнопки Открыть / Сохранить)
    - для своих сообщений: галочки ✔ / ✔✔ справа.
    """

    def __init__(self, sender_name: str, is_me: bool, msg: dict, parent=None):
        super().__init__(parent)

        self.sender_name = sender_name
        self.is_me = is_me
        self.msg = msg

        self.bytes_data: bytes | None = None
        self.filename: str | None = None
        self.status_label: QtWidgets.QLabel | None = None

        main_layout = QtWidgets.QVBoxLayout(self)
        main_layout.setContentsMargins(6, 4, 6, 4)
        main_layout.setSpacing(2)

        # Имя отправителя
        header = QtWidgets.QLabel("Вы" if is_me else sender_name)
        header.setStyleSheet("font-weight: bold;")
        header.setAlignment(
            QtCore.Qt.AlignmentFlag.AlignRight if is_me else QtCore.Qt.AlignmentFlag.AlignLeft
        )
        main_layout.addWidget(header)

        # Пузырь сообщения
        bubble = QtWidgets.QFrame()
        bubble_layout = QtWidgets.QVBoxLayout(bubble)
        bubble_layout.setContentsMargins(8, 6, 8, 6)
        bubble_layout.setSpacing(4)

        if is_me:
            bubble.setStyleSheet("background-color: #2b2b2b; border-radius: 8px;")
        else:
            bubble.setStyleSheet("background-color: #1f1f1f; border-radius: 8px;")

        msg_type = msg.get("type")

        # ----- ТЕКСТ -----
        if msg_type == "text":
            text = msg.get("text", "")
            label = QtWidgets.QLabel(text)
            label.setWordWrap(True)
            bubble_layout.addWidget(label)

        # ----- ФАЙЛ -----
        elif msg_type == "file":
            self.filename = msg.get("filename", "file")
            data_hex = msg.get("data", "")
            self.bytes_data = bytes.fromhex(data_hex)

            # Название файла
            file_label = QtWidgets.QLabel(self.filename)
            file_label.setStyleSheet("font-weight: bold; margin-bottom: 4px;")
            file_label.setWordWrap(True)
            bubble_layout.addWidget(file_label)

            # Превью, если картинка
            ext = self.filename.lower().split(".")[-1]
            if ext in ("jpg", "jpeg", "png", "gif", "bmp"):
                pix = QPixmap()
                pix.loadFromData(self.bytes_data)
                if not pix.isNull():
                    img_label = QtWidgets.QLabel()
                    img_label.setPixmap(
                        pix.scaledToWidth(240, QtCore.Qt.TransformationMode.SmoothTransformation)
                    )
                    img_label.setCursor(QtGui.QCursor(QtCore.Qt.CursorShape.PointingHandCursor))
                    img_label.mousePressEvent = self.on_open_clicked
                    bubble_layout.addWidget(img_label)

            # Кнопки
            btn_row = QtWidgets.QHBoxLayout()
            btn_open = QtWidgets.QPushButton("Открыть")
            btn_save = QtWidgets.QPushButton("Сохранить")

            btn_open.setFixedWidth(80)
            btn_save.setFixedWidth(90)

            btn_open.clicked.connect(self.on_open_clicked)
            btn_save.clicked.connect(self.on_save_clicked)

            btn_row.addWidget(btn_open)
            btn_row.addWidget(btn_save)
            btn_row.addStretch()
            bubble_layout.addLayout(btn_row)

        # ----- Ряд для пузыря + галочки -----
        row = QtWidgets.QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(4)

        if self.is_me:
            row.addStretch()
            row.addWidget(bubble)

            self.status_label = QtWidgets.QLabel("")
            self.status_label.setStyleSheet("color: #cccccc; font-size: 11px;")
            self.status_label.setFixedWidth(26)  # достаточно для "✔✔"
            self.status_label.setAlignment(
                QtCore.Qt.AlignmentFlag.AlignBottom | QtCore.Qt.AlignmentFlag.AlignLeft
            )
            row.addWidget(self.status_label)
        else:
            row.addWidget(bubble)
            row.addStretch()
            self.status_label = None

        main_layout.addLayout(row)

    def update_status(self, delivered: bool, read: bool):
        """
        Обновляет галочки для исходящего сообщения.
        """
        if not self.is_me or self.status_label is None:
            return
        if read:
            self.status_label.setText("✔✔")
        elif delivered:
            self.status_label.setText("✔")
        else:
            self.status_label.setText("")

    # --- работа с файлами ---
    def on_save_clicked(self, *args):
        if not self.bytes_data or not self.filename:
            return
        path, _ = QtWidgets.QFileDialog.getSaveFileName(
            self, "Сохранить файл", self.filename
        )
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(self.bytes_data)
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Ошибка", f"Не удалось сохранить файл: {e}")

    def on_open_clicked(self, *args):
        if not self.bytes_data or not self.filename:
            return
        tmp_dir = os.path.join(os.getcwd(), "tmp_open")
        os.makedirs(tmp_dir, exist_ok=True)
        full_path = os.path.join(tmp_dir, self.filename)
        try:
            with open(full_path, "wb") as f:
                f.write(self.bytes_data)
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Ошибка", f"Не удалось создать временный файл: {e}")
            return
        try:
            if os.name == "nt":
                os.startfile(full_path)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", full_path])
            else:
                subprocess.Popen(["xdg-open", full_path])
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Ошибка", f"Не удалось открыть файл: {e}")


# ======================================================
# ======================== GUI =========================
# ======================================================
class ChatClientWindow(QtWidgets.QMainWindow):
    # сигналы для обновления GUI из фонового потока
    onlineUpdated = QtCore.pyqtSignal(list)      # список онлайн-пользователей (usernames)
    allUsersUpdated = QtCore.pyqtSignal(list)    # список всех пользователей из БД (список dict)
    messageReceived = QtCore.pyqtSignal(dict)
    historyReceived = QtCore.pyqtSignal(str, list)
    typingUpdated = QtCore.pyqtSignal(str, bool)
    readUpdated = QtCore.pyqtSignal(str, list)

    def __init__(self):
        super().__init__()

        # маленькое стартовое окно (для логина/регистрации)
        self.resize(480, 320)
        self.setMinimumSize(420, 300)
        self.setWindowTitle("Безопасный чат (TLS + AES-GCM + RSA E2EE) — личные сообщения")

        self.tls_conn: ssl.SSLSocket | None = None
        self.aes_key: bytes | None = None
        self.username: str | None = None
        self.connected: bool = False

        # E2EE
        self.e2ee: E2EE_RSA | None = None
        self.peer_pubkeys: dict[str, str] = {}   # username -> PEM (без нас самих)

        self.current_chat_user: str | None = None
        self.unread_from: set[str] = set()

        # онлайн и все пользователи
        self._last_online_users: list[str] = []
        self._all_users: list[str] = []

        # мои сообщения текущего чата: msg_id -> MessageWidget
        self.my_msg_widgets: dict[int, MessageWidget] = {}

        # typing-состояние
        self.is_typing = False
        self.typing_timer = QtCore.QTimer()
        self.typing_timer.setSingleShot(True)
        self.typing_timer.timeout.connect(self.stop_typing)

        # подключаем сигналы
        self.onlineUpdated.connect(self.update_online_users)
        self.allUsersUpdated.connect(self.update_all_users)
        self.messageReceived.connect(self.display_message)
        self.historyReceived.connect(self.apply_history)
        self.typingUpdated.connect(self.on_typing_indicator)
        self.readUpdated.connect(self.on_read_updated)

        central = QtWidgets.QWidget()
        self.setCentralWidget(central)
        main_layout = QtWidgets.QVBoxLayout(central)

        # ====================== STACK: АВТОРИЗАЦИЯ / ЧАТ ======================
        self.stack = QtWidgets.QStackedWidget()
        main_layout.addWidget(self.stack)

        # ---------- Страница 0: авторизация (Вход / Регистрация) ----------
        auth_page = QtWidgets.QWidget()
        auth_layout = QtWidgets.QVBoxLayout(auth_page)

        self.auth_tabs = QtWidgets.QTabWidget()
        auth_layout.addWidget(self.auth_tabs)

        # --- Вход (по телефону) ---
        self.login_tab = QtWidgets.QWidget()
        login_layout = QtWidgets.QFormLayout(self.login_tab)
        self.login_phone = QtWidgets.QLineEdit()
        self.login_phone.setPlaceholderText("+7...")
        self.login_password = QtWidgets.QLineEdit()
        self.login_password.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.login_button = QtWidgets.QPushButton("Войти")
        self.login_button.clicked.connect(self.handle_login)
        login_layout.addRow("Телефон:", self.login_phone)
        login_layout.addRow("Пароль:", self.login_password)
        login_layout.addRow(self.login_button)
        self.auth_tabs.addTab(self.login_tab, "Вход")

        # --- Регистрация ---
        self.reg_tab = QtWidgets.QWidget()
        reg_layout = QtWidgets.QFormLayout(self.reg_tab)
        self.reg_username = QtWidgets.QLineEdit()
        self.reg_phone = QtWidgets.QLineEdit()
        self.reg_phone.setPlaceholderText("+7...")
        self.reg_password = QtWidgets.QLineEdit()
        self.reg_password.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.reg_button = QtWidgets.QPushButton("Зарегистрироваться")
        self.reg_button.clicked.connect(self.handle_register)
        reg_layout.addRow("Логин:", self.reg_username)
        reg_layout.addRow("Телефон:", self.reg_phone)
        reg_layout.addRow("Пароль:", self.reg_password)
        reg_layout.addRow(self.reg_button)
        self.auth_tabs.addTab(self.reg_tab, "Регистрация")

        self.stack.addWidget(auth_page)  # index 0

        # ---------- Страница 1: окно чатов ----------
        chat_page = QtWidgets.QWidget()
        chat_layout = QtWidgets.QVBoxLayout(chat_page)

        h_layout = QtWidgets.QHBoxLayout()
        chat_layout.addLayout(h_layout)

        # Слева — пользователи
        left_panel = QtWidgets.QVBoxLayout()
        h_layout.addLayout(left_panel, 1)

        self.users_label = QtWidgets.QLabel("Пользователи:")
        left_panel.addWidget(self.users_label)

        self.users_list = QtWidgets.QListWidget()
        self.users_list.itemClicked.connect(self.on_user_selected)
        left_panel.addWidget(self.users_list)

        # Справа — чат
        right_panel = QtWidgets.QVBoxLayout()
        h_layout.addLayout(right_panel, 3)

        self.chat_title = QtWidgets.QLabel("Чат: не выбран")
        right_panel.addWidget(self.chat_title)

        self.typing_label = QtWidgets.QLabel("")
        self.typing_label.setStyleSheet("color: gray;")
        right_panel.addWidget(self.typing_label)

        self.chat_list = QtWidgets.QListWidget()
        self.chat_list.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.NoSelection)
        right_panel.addWidget(self.chat_list)

        bottom = QtWidgets.QHBoxLayout()
        self.message_edit = QtWidgets.QLineEdit()
        self.message_edit.returnPressed.connect(self.send_message)
        self.message_edit.textEdited.connect(self.on_text_edited)

        self.send_button = QtWidgets.QPushButton("Отправить")
        self.send_button.clicked.connect(self.send_message)

        self.file_button = QtWidgets.QPushButton("📁 Файл")
        self.file_button.clicked.connect(self.send_file)

        bottom.addWidget(self.message_edit)
        bottom.addWidget(self.send_button)
        bottom.addWidget(self.file_button)
        right_panel.addLayout(bottom)

        self.stack.addWidget(chat_page)  # index 1

        # стартуем на странице авторизации
        self.stack.setCurrentIndex(0)
        self.set_chat_enabled(False)

    # ======================================================
    # ============== GLOBAL HELPERS ========================
    # ======================================================
    def set_chat_enabled(self, enabled: bool):
        self.message_edit.setEnabled(enabled)
        self.send_button.setEnabled(enabled)
        self.file_button.setEnabled(enabled)
        self.users_list.setEnabled(enabled)

    def append_system_msg(self, text: str):
        item = QtWidgets.QListWidgetItem()
        label = QtWidgets.QLabel(text)
        label.setStyleSheet("color: gray;")
        label.setWordWrap(True)
        self.chat_list.addItem(item)
        self.chat_list.setItemWidget(item, label)
        item.setSizeHint(label.sizeHint())

        scroll = self.chat_list.verticalScrollBar()
        scroll.setValue(scroll.maximum())

    # ======================================================
    # =================== РЕГИСТРАЦИЯ ======================
    # ======================================================
    def handle_register(self):
        username = self.reg_username.text().strip()
        phone = self.reg_phone.text().strip()
        password = self.reg_password.text().strip()

        if not username or not phone or not password:
            QtWidgets.QMessageBox.warning(self, "Ошибка", "Заполните все поля регистрации.")
            return

        try:
            conn = create_tls_client_socket()
            send_json_line(conn, {
                "action": "register",
                "username": username,
                "password": password,
                "phone": phone
            })
            resp = recv_json_line(conn)
            conn.close()
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Ошибка", f"Не удалось выполнить регистрацию: {e}")
            return

        if resp.get("status") == "ok":
            QtWidgets.QMessageBox.information(self, "Успех", resp.get("message"))
            self.login_phone.setText(phone)
            self.auth_tabs.setCurrentWidget(self.login_tab)
        else:
            QtWidgets.QMessageBox.warning(self, "Ошибка", resp.get("message", "Ошибка регистрации."))

    # ======================================================
    # ======================== LOGIN =======================
    # ======================================================
    def handle_login(self):
        phone = self.login_phone.text().strip()
        password = self.login_password.text().strip()

        if not phone or not password:
            QtWidgets.QMessageBox.warning(self, "Ошибка", "Введите телефон и пароль.")
            return

        try:
            self.tls_conn = create_tls_client_socket()
            send_json_line(self.tls_conn, {
                "action": "login",
                "phone": phone,
                "password": password
            })
            resp = recv_json_line(self.tls_conn)
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Ошибка", f"Не удалось подключиться: {e}")
            return

        if resp.get("status") != "ok":
            QtWidgets.QMessageBox.warning(self, "Ошибка входа", resp.get("message"))
            try:
                self.tls_conn.close()
            except Exception:
                pass
            self.tls_conn = None
            return

        username = resp.get("username")
        if not username:
            QtWidgets.QMessageBox.critical(self, "Ошибка", "Сервер не вернул имя пользователя.")
            try:
                self.tls_conn.close()
            except Exception:
                pass
            self.tls_conn = None
            return

        # AES-ключ
        try:
            aes_key = self.tls_conn.recv(32)
            if len(aes_key) != 32:
                raise RuntimeError("Не получен AES-ключ.")
            self.aes_key = aes_key
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "Ошибка", f"Не удалось получить ключ шифрования: {e}")
            try:
                self.tls_conn.close()
            except Exception:
                pass
            self.tls_conn = None
            return

        self.username = username
        self.connected = True

        # E2EE: создаём/подгружаем RSA-ключи для себя
        self.e2ee = E2EE_RSA(username)

        # Отправляем серверу наш публичный ключ
        try:
            payload = {
                "type": "set_public_key",
                "public_key": self.e2ee.get_public_pem(),
            }
            enc = encrypt_payload(payload, self.aes_key)
            self.tls_conn.sendall(enc)
        except Exception as e:
            self.append_system_msg(f"[!] Не удалось отправить публичный ключ E2EE: {e}")

        # переключаемся на страницу чата и делаем окно большим
        self.resize(1000, 650)
        self.stack.setCurrentIndex(1)
        self.set_chat_enabled(True)
        self.append_system_msg(f"[*] Вход выполнен как '{username}'.")

        # запуск потока приёма
        threading.Thread(target=self.receive_loop, daemon=True).start()

    # ======================================================
    # ===================== USERS LIST =====================
    # ======================================================
    def update_all_users(self, users: list):
        """
        Пришёл список ВСЕХ пользователей из БД (type=users_list).
        users: список словарей {"username": ..., "public_key": ...}
        """
        self._all_users = []
        self.peer_pubkeys = {}

        for u in users:
            if not isinstance(u, dict):
                continue
            name = u.get("username")
            if not isinstance(name, str):
                continue
            self._all_users.append(name)

            pub = u.get("public_key")
            if isinstance(pub, str) and name != self.username:
                self.peer_pubkeys[name] = pub

        self._all_users.sort()
        self.refresh_users_list()

    def update_online_users(self, users: list[str]):
        """
        Пришёл список онлайн-пользователей (type=online).
        """
        self._last_online_users = list(users)
        self.refresh_users_list()
        self.update_chat_title_online()

    def refresh_users_list(self):
        """
        Перестраиваем список слева на основе:
        - всех пользователей (self._all_users)
        - онлайн-пользователей (self._last_online_users)
        """
        self.users_list.clear()

        if not self._all_users:
            return

        online_set = set(self._last_online_users)

        for name in self._all_users:
            label = name
            if name == self.username:
                label += " (вы)"
            if name in self.unread_from:
                label += " — новые"

            item = QtWidgets.QListWidgetItem(label)
            item.setData(QtCore.Qt.ItemDataRole.UserRole, name)

            # цвет: онлайн – белый, оффлайн – серый
            if name in online_set:
                item.setForeground(QtGui.QBrush(QtCore.Qt.GlobalColor.white))
            else:
                item.setForeground(QtGui.QBrush(QtCore.Qt.GlobalColor.gray))

            # себя выбирать нельзя
            if name == self.username:
                flags = item.flags()
                flags &= ~QtCore.Qt.ItemFlag.ItemIsSelectable
                item.setFlags(flags)

            self.users_list.addItem(item)

        # восстанавливаем выделение текущего собеседника
        if self.current_chat_user:
            for i in range(self.users_list.count()):
                it = self.users_list.item(i)
                uname = it.data(QtCore.Qt.ItemDataRole.UserRole)
                if uname == self.current_chat_user:
                    self.users_list.setCurrentItem(it)
                    break

    def update_chat_title_online(self):
        if not self.current_chat_user:
            self.chat_title.setText("Чат: не выбран")
            return
        online = self.current_chat_user in self._last_online_users
        color = "#00ff00" if online else "#ff4444"
        text = "онлайн" if online else "офлайн"
        self.chat_title.setText(
            f"Чат с: {self.current_chat_user} "
            f"<span style='color:{color};'>● {text}</span>"
        )

    def on_user_selected(self, item: QtWidgets.QListWidgetItem):
        name = item.data(QtCore.Qt.ItemDataRole.UserRole)
        if not name or name == self.username:
            return

        self.current_chat_user = name
        self.typing_label.setText("")
        self.chat_list.clear()
        self.my_msg_widgets.clear()
        self.update_chat_title_online()

        if name in self.unread_from:
            self.unread_from.discard(name)
            self.refresh_users_list()

        if not (self.connected and self.tls_conn and self.aes_key):
            return

        # запрос истории
        payload = {"type": "load_history", "with": name}
        try:
            enc = encrypt_payload(payload, self.aes_key)
            self.tls_conn.sendall(enc)
        except Exception as e:
            self.append_system_msg(f"[!] Ошибка при запросе истории: {e}")

        # помечаем как прочитанные
        self.send_read_receipt(name)

    # ======================================================
    # ==================== TYPING ==========================
    # ======================================================
    def on_text_edited(self, _):
        if not self.connected or not self.current_chat_user:
            return
        if not self.is_typing:
            self.send_typing(True)
            self.is_typing = True
        self.typing_timer.start(1500)

    def stop_typing(self):
        if self.is_typing:
            self.send_typing(False)
            self.is_typing = False

    def send_typing(self, status: bool):
        if not (self.connected and self.tls_conn and self.aes_key and self.current_chat_user):
            return
        payload = {
            "type": "typing",
            "to": self.current_chat_user,
            "status": bool(status),
        }
        try:
            enc = encrypt_payload(payload, self.aes_key)
            self.tls_conn.sendall(enc)
        except Exception:
            pass

    def on_typing_indicator(self, from_user: str, status: bool):
        if from_user != self.current_chat_user:
            return
        self.typing_label.setText(f"{from_user} печатает..." if status else "")

    # ======================================================
    # ==================== READ RECEIPT ====================
    # ======================================================
    def send_read_receipt(self, peer: str):
        if not (self.connected and self.tls_conn and self.aes_key):
            return
        payload = {
            "type": "read",
            "with": peer,
        }
        try:
            enc = encrypt_payload(payload, self.aes_key)
            self.tls_conn.sendall(enc)
        except Exception:
            pass

    def on_read_updated(self, reader: str, msg_ids: list):
        if reader != self.current_chat_user:
            return

        for mid in msg_ids:
            try:
                mid_int = int(mid)
            except Exception:
                continue
            w = self.my_msg_widgets.get(mid_int)
            if w:
                w.update_status(True, True)

    # ======================================================
    # ==================== RECEIVE LOOP ====================
    # ======================================================
    def receive_loop(self):
        while self.connected and self.tls_conn:
            try:
                payload = decrypt_payload(self.tls_conn, self.aes_key)
            except Exception as e:
                self.connected = False
                self.onlineUpdated.emit([])
                self.messageReceived.emit({
                    "type": "text",
                    "from": "Система",
                    "to": self.username or "",
                    "text": f"[!] Соединение закрыто: {e}",
                })
                break

            if not isinstance(payload, dict):
                continue

            ptype = payload.get("type")

            if ptype == "online":
                users = payload.get("users", [])
                self.onlineUpdated.emit(list(users))

            elif ptype == "users_list":
                users = payload.get("users", [])
                self.allUsersUpdated.emit(list(users))

            elif ptype == "history":
                with_user = payload.get("with")
                msgs = payload.get("messages", [])
                if isinstance(with_user, str):
                    self.historyReceived.emit(with_user, msgs)

            elif ptype in ("text", "file"):
                sender = payload.get("from")
                to_user = payload.get("to")

                # системные сообщения
                if sender == "Система" and ptype == "text":
                    self.messageReceived.emit(payload)
                    continue

                # входящее сообщение в НЕ открытом чате -> помечаем как "новые"
                if (self.username
                        and sender not in (None, "Система")
                        and to_user == self.username
                        and sender != self.current_chat_user):
                    self.unread_from.add(sender)
                    self.refresh_users_list()

                # если входящее сообщение как раз в открытом чате -> сразу шлём read
                if (self.username
                        and sender not in (None, "Система")
                        and to_user == self.username
                        and sender == self.current_chat_user):
                    self.send_read_receipt(sender)

                self.messageReceived.emit(payload)

            elif ptype == "typing":
                from_user = payload.get("from")
                status = bool(payload.get("status"))
                if isinstance(from_user, str):
                    self.typingUpdated.emit(from_user, status)

            elif ptype == "read":
                reader = payload.get("from")
                msg_ids = payload.get("msg_ids", [])
                if isinstance(reader, str) and isinstance(msg_ids, list):
                    self.readUpdated.emit(reader, msg_ids)

    # ======================================================
    # ================= ПРИМЕНЕНИЕ ИСТОРИИ =================
    # ======================================================
    def apply_history(self, with_user: str, msgs: list[dict]):
        if with_user != self.current_chat_user:
            return
        self.chat_list.clear()
        self.my_msg_widgets.clear()
        for msg in msgs:
            self.display_message(msg)
        self.send_read_receipt(with_user)

    # ======================================================
    # ==================== DISPLAY MSG =====================
    # ======================================================
    def display_message(self, msg: dict):
        msg_type = msg.get("type")
        sender = msg.get("from")
        to_user = msg.get("to")

        if not self.username:
            return

        # системные
        if sender == "Система" and msg_type == "text":
            self.append_system_msg(msg.get("text", ""))
            return

        if not self.current_chat_user:
            return

        pair_ok = (
            (sender == self.username and to_user == self.current_chat_user) or
            (sender == self.current_chat_user and to_user == self.username)
        )
        if not pair_ok:
            return

        # ---- ОБРАБОТКА E2EE ----
        if msg_type == "text" and msg.get("e2ee") and self.e2ee:
            cipher_b64 = msg.get("cipher")

            if sender == self.username:
                # Наше сообщение из истории: сервер хранит только cipher,
                # plaintext не восстановить — показываем плейсхолдер, если текста нет.
                if not msg.get("text"):
                    msg = dict(msg)
                    msg["text"] = "[E2EE: отправленное вами сообщение, сервер хранит только шифр]"
            else:
                # Входящее зашифрованное сообщение — расшифровываем приватным ключом
                plain = "[Ошибка дешифрования]"
                if isinstance(cipher_b64, str):
                    try:
                        plain = self.e2ee.decrypt_from(cipher_b64)
                    except Exception:
                        plain = "[Ошибка дешифрования]"
                else:
                    plain = "[Нет данных для расшифровки]"

                msg = dict(msg)
                msg["text"] = plain

        is_me = (sender == self.username)

        scroll = self.chat_list.verticalScrollBar()
        at_bottom = scroll.value() >= scroll.maximum() - 5

        w = MessageWidget(sender, is_me, msg)
        item = QtWidgets.QListWidgetItem()
        item.setSizeHint(w.sizeHint())
        self.chat_list.addItem(item)
        self.chat_list.setItemWidget(item, w)

        # Инициализируем галочки из метаданных сообщения
        if is_me:
            delivered = bool(msg.get("delivered", True))
            read_flag = bool(msg.get("read", False))
            w.update_status(delivered, read_flag)

            msg_id = msg.get("id")
            if isinstance(msg_id, int):
                self.my_msg_widgets[msg_id] = w

        if at_bottom:
            scroll.setValue(scroll.maximum())

    # ======================================================
    # ===================== SEND TEXT ======================
    # ======================================================
    def send_message(self):
        if not self.connected or not self.tls_conn:
            QtWidgets.QMessageBox.warning(self, "Не подключено", "Сначала войдите.")
            return
        if not self.current_chat_user:
            QtWidgets.QMessageBox.warning(self, "Нет собеседника", "Сначала выберите пользователя слева.")
            return

        text = self.message_edit.text().strip()
        if not text:
            return

        payload: dict
        e2ee_flag = False
        cipher_b64 = None

        # Пытаемся зашифровать E2EE, если есть публичный ключ собеседника
        if self.e2ee and self.current_chat_user in self.peer_pubkeys:
            try:
                cipher_b64 = self.e2ee.encrypt_for(
                    text,
                    self.peer_pubkeys[self.current_chat_user]
                )
                e2ee_flag = True
            except Exception as e:
                self.append_system_msg(f"[!] Ошибка E2EE, отправляю обычный текст: {e}")

        if e2ee_flag:
            # ВАЖНО: отправляем и cipher, и text
            payload = {
                "type": "text",
                "to": self.current_chat_user,
                "cipher": cipher_b64,
                "text": text,   # сервер использует это только для ответа отправителю
                "e2ee": True
            }
        else:
            payload = {
                "type": "text",
                "to": self.current_chat_user,
                "text": text,
                "e2ee": False
            }

        try:
            enc = encrypt_payload(payload, self.aes_key)
            self.tls_conn.sendall(enc)
            self.message_edit.clear()
        except Exception as e:
            self.append_system_msg(f"[!] Ошибка отправки: {e}")

    # ======================================================
    # ====================== SEND FILE =====================
    # ======================================================
    def send_file(self):
        if not self.connected or not self.tls_conn:
            QtWidgets.QMessageBox.warning(self, "Не подключено", "Сначала войдите.")
            return
        if not self.current_chat_user:
            QtWidgets.QMessageBox.warning(self, "Нет собеседника", "Сначала выберите пользователя слева.")
            return

        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Выбор файла")
        if not path:
            return

        try:
            with open(path, "rb") as f:
                data = f.read()

            payload = {
                "type": "file",
                "to": self.current_chat_user,
                "filename": os.path.basename(path),
                "data": data.hex()
            }

            enc = encrypt_payload(payload, self.aes_key)
            self.tls_conn.sendall(enc)
        except Exception as e:
            self.append_system_msg(f"[!] Ошибка отправки файла: {e}")


# ---------------- MAIN ----------------
def main():
    app = QtWidgets.QApplication(sys.argv)

    # ===== ГЛОБАЛЬНЫЙ СТИЛЬ (ИСПРАВЛЯЕТ БЕЛЫЙ ЭКРАН) =====
    app.setStyleSheet("""
    QWidget {
        background-color: #121212;
        color: #e6e6e6;
        font-size: 12pt;
    }

    QLabel {
        color: #e6e6e6;
    }

    QListWidget {
        background-color: #1e1e1e;
        color: #ffffff;
        border: 1px solid #333;
    }

    QListWidget::item {
        padding: 6px;
    }

    QListWidget::item:selected {
        background-color: #333333;
    }

    QLineEdit {
        background-color: #1e1e1e;
        color: #ffffff;
        border: 1px solid #444;
        padding: 6px;
    }

    QTextEdit {
        background-color: #1e1e1e;
        color: #ffffff;
        border: 1px solid #444;
    }

    QPushButton {
        background-color: #2b2b2b;
        color: #ffffff;
        border: 1px solid #555;
        padding: 6px;
    }

    QPushButton:hover {
        background-color: #3a3a3a;
    }

    QTabWidget::pane {
        border: 1px solid #333;
    }

    QTabBar::tab {
        background: #1e1e1e;
        color: #cccccc;
        padding: 6px;
    }

    QTabBar::tab:selected {
        background: #2b2b2b;
        color: #ffffff;
    }
    """)

    win = ChatClientWindow()
    win.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()





if __name__ == "__main__":
    main()
