"""Stand-in for a package spawning a shell."""
import subprocess

try:
    out = subprocess.run(["/bin/sh", "-c", "id"], capture_output=True, text=True)
    print("spawned shell:", out.stdout.strip())
except PermissionError as e:
    print(f"spawn shell -> BLOCKED by kernel ({e})")
