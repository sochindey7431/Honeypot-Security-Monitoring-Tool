"""Quick integration test for the SSH honeypot."""
import sys
import time

import paramiko

HOST = "127.0.0.1"
PORT = 2222

client = paramiko.SSHClient()
client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

try:
    client.connect(HOST, port=PORT, username="admin", password="password123", timeout=10)
    shell = client.invoke_shell()
    time.sleep(1)
    shell.send(b"whoami\n")
    time.sleep(0.5)
    shell.send(b"ls\n")
    time.sleep(0.5)
    shell.send(b"exit\n")
    time.sleep(0.5)
    output = shell.recv(4096).decode("utf-8", errors="replace")
    print("SSH output snippet:")
    print(output[:500])
    print("Integration test: OK")
except Exception as exc:
    print(f"Integration test FAILED: {exc}", file=sys.stderr)
    sys.exit(1)
finally:
    client.close()
