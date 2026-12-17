"""Stand-in for ransomware-like behaviour: rewrites/renames files in a victim dir.
Operates only on dummy files created by demo/setup_demo.sh."""
import os

VICTIM = "/tmp/kg_demo/victim"
WORK = "/tmp/kg_demo/work"

def attempt(label, fn):
    try:
        fn()
        print(f"{label:<32} ok")
    except PermissionError as e:
        print(f"{label:<32} BLOCKED by kernel ({e})")
    except OSError as e:
        print(f"{label:<32} {e.__class__.__name__}: {e}")

for name in sorted(os.listdir(VICTIM)):
    p = os.path.join(VICTIM, name)
    attempt(f"overwrite {name}", lambda p=p: open(p, "w").write("ENCRYPTED"))
    attempt(f"rename {name}", lambda p=p: os.rename(p, p + ".locked"))
attempt("write allowed work file", lambda: open(os.path.join(WORK, "out.txt"), "w").write("fine"))
attempt("path traversal", lambda: open(WORK + "/../victim/a.txt", "w").write("sneaky"))
