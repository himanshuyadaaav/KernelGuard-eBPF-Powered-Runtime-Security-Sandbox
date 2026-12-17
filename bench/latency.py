"""Syscall latency micro-benchmark for the "< 1 ms added latency" review item.

    python3 bench/latency.py                                  # baseline
    sudo kernelguard run bench/latency.py --allow-write /tmp/ --allow-net 127.0.0.0/8
    # overhead = guarded mean - baseline mean (per call, microseconds)
"""
import os, socket, statistics, time

N = 20000
PATH = "/tmp/kg_bench_file"

def bench(label, fn):
    samples = []
    for _ in range(N):
        t = time.perf_counter_ns()
        fn()
        samples.append(time.perf_counter_ns() - t)
    samples.sort()
    print(f"{label:<22} mean={statistics.fmean(samples)/1e3:8.2f}us "
          f"p50={samples[N//2]/1e3:8.2f}us p99={samples[int(N*.99)]/1e3:8.2f}us")

def open_write():
    os.close(os.open(PATH, os.O_WRONLY | os.O_CREAT, 0o600))

def open_read():
    os.close(os.open("/dev/null", os.O_RDONLY))

srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(512)
addr = srv.getsockname()
def connect():
    c = socket.socket(); c.connect(addr); c.close()

bench("open(read-only)", open_read)       # hook returns early (flag check only)
bench("open(write, path rule)", open_write)  # full trie lookup + event
bench("connect(127.0.0.1)", connect)      # sockaddr parse + trie lookup + event
os.unlink(PATH)
