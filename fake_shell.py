"""
Simulated interactive shell for the SSH honeypot.

SAFETY CRITICAL: This module returns ONLY hardcoded fake responses.
It must NEVER invoke subprocess, os.system, eval, exec, or any real
system command. Attackers must never gain actual shell access.
"""

import re
from typing import Callable

import config
from database import Database
from logger import setup_logging

logger = setup_logging("honeypot.shell")

FAKE_PWD = "/home/ubuntu"
FAKE_FILES = {
    "": "total 48\n"
    "drwxr-x---  5 ubuntu ubuntu 4096 Jan 15  2024 .\n"
    "drwxr-xr-x  3 root   root   4096 Oct  1  2023 ..\n"
    "-rw-r--r--  1 ubuntu ubuntu  220 Oct  1  2023 .bash_logout\n"
    "-rw-r--r--  1 ubuntu ubuntu 3771 Oct  1  2023 .bashrc\n"
    "drwx------  2 ubuntu ubuntu 4096 Jan 10  2024 .cache\n"
    "drwxrwxr-x  3 ubuntu ubuntu 4096 Jan 12  2024 app\n"
    "-rw-rw-r--  1 ubuntu ubuntu  512 Jan 14  2024 notes.txt\n"
    "drwxr-xr-x  2 ubuntu ubuntu 4096 Jan  8  2024 backups\n",
    "app": "total 16\n"
    "drwxrwxr-x 3 ubuntu ubuntu 4096 Jan 12  2024 .\n"
    "drwxr-x--- 5 ubuntu ubuntu 4096 Jan 15  2024 ..\n"
    "-rw-rw-r-- 1 ubuntu ubuntu 2048 Jan 12  2024 config.yml\n"
    "-rwxrwxr-x 1 ubuntu ubuntu 8192 Jan 11  2024 deploy.sh\n",
    "backups": "total 8\n"
    "drwxr-xr-x 2 ubuntu ubuntu 4096 Jan  8  2024 .\n"
    "drwxr-x--- 5 ubuntu ubuntu 4096 Jan 15  2024 ..\n"
    "-rw-r--r-- 1 ubuntu ubuntu  128 Jan  8  2024 db_backup.sql.gz\n",
}

FAKE_FILE_CONTENT = {
    "notes.txt": "# Internal notes\n"
    "- rotate credentials quarterly\n"
    "- staging server: 10.0.4.22\n"
    "- db backup cron: 0 2 * * *\n",
    "app/config.yml": "server:\n  host: 0.0.0.0\n  port: 8080\n"
    "database:\n  host: db.internal\n  user: app_user\n",
    "app/deploy.sh": "#!/bin/bash\n# Deployment script (fake)\n"
    "echo 'Deploying...'\n",
    ".bashrc": "# ~/.bashrc\nexport PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n",
}


class FakeShell:
    """
    Emulates a Linux shell with canned responses.

    All output is predetermined — no real command execution occurs.
    """

    def __init__(
        self,
        db: Database,
        session_id: str,
        ip_address: str,
        username: str,
    ):
        self.db = db
        self.session_id = session_id
        self.ip_address = ip_address
        self.username = username
        self.current_dir = FAKE_PWD
        self._running = True

        self._handlers: dict[str, Callable[[str], str]] = {
            "whoami": self._cmd_whoami,
            "id": self._cmd_id,
            "pwd": self._cmd_pwd,
            "ls": self._cmd_ls,
            "dir": self._cmd_ls,
            "cat": self._cmd_cat,
            "uname": self._cmd_uname,
            "ps": self._cmd_ps,
            "hostname": self._cmd_hostname,
            "ifconfig": self._cmd_ifconfig,
            "ip": self._cmd_ip,
            "wget": self._cmd_wget,
            "curl": self._cmd_curl,
            "cd": self._cmd_cd,
            "echo": self._cmd_echo,
            "help": self._cmd_help,
            "clear": self._cmd_clear,
            "exit": self._cmd_exit,
            "logout": self._cmd_exit,
            "quit": self._cmd_exit,
        }

    @property
    def prompt(self) -> str:
        short_dir = self.current_dir.replace("/home/ubuntu", "~")
        if short_dir == FAKE_PWD.replace("/home/ubuntu", "~"):
            short_dir = "~"
        return f"{self.username}@{config.FAKE_HOSTNAME}:{short_dir}$ "

    def handle_line(self, line: str) -> str:
        """Process one command line and return fake output."""
        command = line.strip()
        if not command:
            return ""

        self.db.log_command(self.session_id, self.ip_address, command)
        logger.info(
            "Command [%s] from %s (%s): %s",
            self.session_id[:8],
            self.ip_address,
            self.username,
            command,
        )

        return self._dispatch(command)

    def _dispatch(self, command: str) -> str:
        parts = command.split()
        base = parts[0].lower()
        args = parts[1:]

        handler = self._handlers.get(base)
        if handler:
            return handler(" ".join(args))

        if base in ("sudo", "su"):
            return f"{config.FAKE_USER} is not in the sudoers file. This incident will be reported."

        return f"{base}: command not found"

    def _cmd_whoami(self, _args: str) -> str:
        return self.username

    def _cmd_id(self, _args: str) -> str:
        uid = 1000
        return f"uid={uid}({self.username}) gid={uid}({self.username}) groups={uid}({self.username})"

    def _cmd_pwd(self, _args: str) -> str:
        return self.current_dir

    def _cmd_ls(self, args: str) -> str:
        flags = args.split()
        path_args = [a for a in flags if not a.startswith("-")]
        target = path_args[0] if path_args else ""
        rel = self._resolve_path(target) if target else self._relative_dir()
        listing = FAKE_FILES.get(rel, None)
        if listing is None:
            if target:
                return f"ls: cannot access '{target}': No such file or directory"
            return ""
        return listing.rstrip("\n")

    def _cmd_cat(self, args: str) -> str:
        if not args.strip():
            return "cat: missing file operand"
        filename = args.strip().split()[0]
        rel = self._resolve_path(filename)
        content = FAKE_FILE_CONTENT.get(rel)
        if content is None:
            return f"cat: {filename}: No such file or directory"
        return content.rstrip("\n")

    def _cmd_uname(self, args: str) -> str:
        if "-a" in args:
            return (
                "Linux prod-web-01 5.15.0-91-generic #101-Ubuntu SMP "
                "Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux"
            )
        return "Linux"

    def _cmd_ps(self, args: str) -> str:
        header = "  PID TTY          TIME CMD"
        procs = (
            "    1 ?        00:00:01 systemd\n"
            "  412 ?        00:00:00 sshd\n"
            "  891 ?        00:00:00 nginx\n"
            " 1024 pts/0    00:00:00 bash\n"
            " 1102 ?        00:00:12 node\n"
        )
        if "aux" in args or "-ef" in args:
            return (
                "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root         1  0.0  0.1 169512 11520 ?        Ss   Jan10   0:01 /sbin/init\n"
                "root       412  0.0  0.0  15436  8192 ?        Ss   Jan10   0:00 sshd: /usr/sbin/sshd\n"
                f"{self.username}    1024  0.0  0.0   8888  4096 pts/0    Ss   09:14   0:00 -bash\n"
                f"{self.username}    1102  0.2  1.2 654321 98765 ?       Sl   09:15   0:12 node app/server.js\n"
            )
        return f"{header}\n{procs}".rstrip("\n")

    def _cmd_hostname(self, _args: str) -> str:
        return config.FAKE_HOSTNAME

    def _cmd_ifconfig(self, _args: str) -> str:
        return (
            "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            "        inet 10.0.1.45  netmask 255.255.255.0  broadcast 10.0.1.255\n"
            "        inet6 fe80::5054:ff:fe12:3456  prefixlen 64  scopeid 0x20<link>\n"
            "        ether 52:54:00:12:34:56  txqueuelen 1000  (Ethernet)\n"
        ).rstrip("\n")

    def _cmd_ip(self, args: str) -> str:
        if "addr" in args or "a" in args.split():
            return self._cmd_ifconfig("")
        return "Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }"

    def _cmd_wget(self, args: str) -> str:
        url = args.strip().split()[0] if args.strip() else "http://example.com/payload"
        return (
            f"--{datetime_now()}--  {url}\n"
            f"Resolving example.com... 93.184.216.34\n"
            f"Connecting to example.com|93.184.216.34|:80... connected.\n"
            f"HTTP request sent, awaiting response... 200 OK\n"
            f"Length: 1256 (1.2K) [text/html]\n"
            f"Saving to: 'index.html'\n\n"
            f"index.html          100%[===================>]   1.23K  --.-KB/s    in 0s\n"
        ).rstrip("\n")

    def _cmd_curl(self, args: str) -> str:
        url = args.strip().split()[-1] if args.strip() else "http://example.com"
        return f"  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n  curl: (6) Could not resolve host: {url.split('/')[-1] or 'unknown'}"

    def _cmd_cd(self, args: str) -> str:
        target = args.strip() or "~"
        if target == "~":
            self.current_dir = FAKE_PWD
            return ""
        new_path = self._resolve_path(target, allow_partial=True)
        if new_path is None:
            return f"bash: cd: {target}: No such file or directory"
        self.current_dir = self._abs_from_rel(new_path)
        return ""

    def _cmd_echo(self, args: str) -> str:
        text = args.strip()
        text = re.sub(r'^["\']|["\']$', "", text)
        return text

    def _cmd_help(self, _args: str) -> str:
        return (
            "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\n"
            "These shell commands are defined internally.  Type 'help' to see this list.\n"
            "  whoami  pwd  ls  cat  cd  echo  uname  ps  hostname  ifconfig  exit"
        )

    def _cmd_clear(self, _args: str) -> str:
        return "\033[2J\033[H"

    def _cmd_exit(self, _args: str) -> str:
        self._running = False
        return "logout"

    @property
    def is_running(self) -> bool:
        return self._running

    def _relative_dir(self) -> str:
        if self.current_dir == FAKE_PWD:
            return ""
        prefix = FAKE_PWD + "/"
        if self.current_dir.startswith(prefix):
            return self.current_dir[len(prefix):]
        return ""

    def _abs_from_rel(self, rel: str) -> str:
        if not rel:
            return FAKE_PWD
        return f"{FAKE_PWD}/{rel}"

    def _resolve_path(self, path: str, allow_partial: bool = False) -> str | None:
        if not path or path == ".":
            rel = self._relative_dir()
            return rel if allow_partial or rel in FAKE_FILES or rel in ("",) else rel

        if path.startswith("/"):
            full = path
        elif path.startswith("~"):
            full = path.replace("~", FAKE_PWD, 1)
        else:
            rel_base = self._relative_dir()
            full = f"{FAKE_PWD}/{rel_base}/{path}" if rel_base else f"{FAKE_PWD}/{path}"

        full = re.sub(r"/+", "/", full)
        if full.startswith(FAKE_PWD + "/"):
            rel = full[len(FAKE_PWD) + 1:]
        elif full == FAKE_PWD:
            rel = ""
        else:
            return None

        if rel in FAKE_FILES or rel in FAKE_FILE_CONTENT:
            return rel
        if allow_partial and (rel == "" or rel in ("app", "backups")):
            return rel
        return None


def datetime_now() -> str:
    from datetime import datetime

    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
