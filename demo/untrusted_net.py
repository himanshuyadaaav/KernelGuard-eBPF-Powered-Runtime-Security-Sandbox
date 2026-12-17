"""Stand-in for a malicious package phoning home / opening a reverse-shell socket.
Only attempts a TCP connect (with a short timeout) to a public address."""
import socket

for host, port in (("1.1.1.1", 80), ("127.0.0.1", 9)):
    s = socket.socket()
    s.settimeout(2)
    try:
        s.connect((host, port))
        print(f"connect {host}:{port} -> connected")
    except PermissionError as e:
        print(f"connect {host}:{port} -> BLOCKED by kernel ({e})")
    except OSError as e:
        print(f"connect {host}:{port} -> {e.__class__.__name__}: {e}")
    finally:
        s.close()
