"""
Fake SSH server using Paramiko.

Why Paramiko over raw sockets:
  Real SSH clients (OpenSSH, PuTTY, etc.) speak the full SSH-2 protocol —
  key exchange, encryption, channel multiplexing. Implementing that from
  scratch with raw sockets would be error-prone and fragile. Paramiko
  provides a battle-tested ServerInterface that handles the protocol
  correctly while we control authentication and the interactive shell.

SAFETY: Authentication always succeeds (to capture credentials), but the
session is dropped into fake_shell.py which never executes real commands.
"""

import socket
import threading
from typing import Callable

import paramiko

import config
from alert import check_and_alert
from database import Database
from fake_shell import FakeShell
from geo_lookup import lookup_ip
from logger import setup_logging

logger = setup_logging("honeypot.ssh")

# Paramiko requires host keys; generate ephemeral RSA key at startup.
_host_key: paramiko.RSAKey | None = None


def _get_host_key() -> paramiko.RSAKey:
    global _host_key
    if _host_key is None:
        _host_key = paramiko.RSAKey.generate(2048)
    return _host_key


class HoneypotServerInterface(paramiko.ServerInterface):
    """Accept any username/password — honeypot captures all attempts."""

    def __init__(self, client_ip: str, on_auth: Callable[[str, str], None]):
        super().__init__()
        self.client_ip = client_ip
        self._on_auth = on_auth
        self.username: str | None = None

    def check_auth_password(self, username: str, password: str) -> int:
        self.username = username
        self._on_auth(username, password)
        logger.info(
            "Auth attempt from %s: user=%r pass=%r",
            self.client_ip,
            username,
            password,
        )
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        self.username = username
        self._on_auth(username, f"[publickey:{key.get_name()}]")
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username: str) -> str:
        return "password,publickey"

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel: paramiko.Channel) -> bool:
        return True

    def check_channel_pty_request(
        self,
        channel: paramiko.Channel,
        term: str,
        width: int,
        height: int,
        width_pixels: int,
        height_pixels: int,
        modes: dict,
    ) -> bool:
        return True


class SSHHoneypot:
    """Multi-threaded fake SSH listener."""

    def __init__(self, db: Database):
        self.db = db
        self._server_socket: socket.socket | None = None
        self._running = False
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_socket.bind((config.SSH_HOST, config.SSH_PORT))
        self._server_socket.listen(100)
        self._running = True

        logger.info(
            "SSH honeypot listening on %s:%d",
            config.SSH_HOST,
            config.SSH_PORT,
        )

        while self._running:
            try:
                client, addr = self._server_socket.accept()
            except OSError:
                if self._running:
                    logger.exception("Accept failed")
                break

            thread = threading.Thread(
                target=self._handle_client,
                args=(client, addr[0]),
                daemon=True,
            )
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        self._running = False
        if self._server_socket:
            try:
                self._server_socket.close()
            except OSError:
                pass
        logger.info("SSH honeypot stopped")

    def _handle_client(self, client_socket: socket.socket, client_ip: str) -> None:
        transport = None
        try:
            transport = paramiko.Transport(client_socket)
            transport.local_version = config.SSH_BANNER
            transport.add_server_key(_get_host_key())

            session_id = self.db.create_session_id()
            auth_data: dict[str, str] = {}

            def on_auth(username: str, password: str) -> None:
                geo = lookup_ip(client_ip)
                self.db.log_login(
                    session_id=session_id,
                    ip_address=client_ip,
                    username=username,
                    password=password,
                    country=geo["country"],
                    city=geo["city"],
                )
                auth_data["username"] = username
                auth_data["password"] = password
                auth_data["logged"] = "1"

                threading.Thread(
                    target=check_and_alert,
                    args=(
                        self.db,
                        client_ip,
                        username,
                        password,
                        geo["country"],
                        geo["city"],
                    ),
                    daemon=True,
                ).start()

            server = HoneypotServerInterface(client_ip, on_auth)
            transport.start_server(server=server)

            channel = transport.accept(20)
            if channel is None:
                logger.warning("No channel from %s", client_ip)
                return

            if auth_data.get("logged") != "1":
                geo = lookup_ip(client_ip)
                username = server.username or "unknown"
                self.db.log_login(
                    session_id=session_id,
                    ip_address=client_ip,
                    username=username,
                    password="[no-password]",
                    country=geo["country"],
                    city=geo["city"],
                )
                auth_data["username"] = username

            username = auth_data.get("username", "ubuntu")
            shell = FakeShell(self.db, session_id, client_ip, username)

            channel.send(
                f"\r\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n"
                f" * Documentation:  https://help.ubuntu.com\r\n\r\n"
                f"Last login: Thu Jan 15 08:42:11 2024 from 203.0.113.45\r\n"
            )
            channel.send(shell.prompt)

            buffer = ""
            while shell.is_running and transport.is_active():
                if channel.recv_ready():
                    data = channel.recv(1024).decode("utf-8", errors="replace")
                    if not data:
                        break

                    buffer += data
                    while "\r" in buffer or "\n" in buffer or "\x7f" in buffer:
                        if "\x7f" in buffer:
                            idx = buffer.index("\x7f")
                            if idx > 0:
                                buffer = buffer[: idx - 1] + buffer[idx + 1 :]
                                channel.send("\b \b")
                            else:
                                buffer = buffer.replace("\x7f", "", 1)
                            continue

                        for sep in ("\r\n", "\n", "\r"):
                            if sep in buffer:
                                line, buffer = buffer.split(sep, 1)
                                break
                        else:
                            break

                        line = line.strip()
                        channel.send("\r\n")

                        if line.lower() in ("exit", "logout", "quit"):
                            output = shell.handle_line(line)
                            if output:
                                channel.send(output + "\r\n")
                            break

                        output = shell.handle_line(line)
                        if output:
                            channel.send(output.replace("\n", "\r\n") + "\r\n")

                        if shell.is_running:
                            channel.send(shell.prompt)

                if channel.exit_status_ready():
                    break

        except paramiko.SSHException as exc:
            logger.debug("SSH session error from %s: %s", client_ip, exc)
        except Exception as exc:
            logger.exception("Client handler error from %s: %s", client_ip, exc)
        finally:
            try:
                if transport:
                    transport.close()
            except Exception:
                pass
            try:
                client_socket.close()
            except Exception:
                pass
            logger.info("Connection closed: %s", client_ip)
