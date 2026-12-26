"""Bound the metadata work before process and node name resolution."""
import ctypes as c
import heapq
from pathlib import Path
import sys

def load_native():
    if sys.platform != "win32":
        return None
    root = Path(__file__).resolve().parents[1]
    for folder in (root, root / "build/rust/release"):
        try:
            top = c.CDLL(str(folder / "wing_traffic.dll")).wing_top
            top.argtypes = [c.POINTER(c.c_uint64), c.c_size_t, c.c_size_t, c.POINTER(c.c_size_t)]
            top.restype = c.c_size_t
            return top
        except (AttributeError, OSError):
            continue

native = load_native()

def top_rows(items, limit=500):
    n = len(items)
    if limit <= 0:
        return []
    if native and limit < n <= 1_000_000:
        pairs = (c.c_uint64 * (2*n))()
        for i, item in enumerate(items):
            pairs[2*i] = item.get("upload", 0)
            pairs[2*i+1] = item.get("download", 0)
        result = (c.c_size_t * limit)()
        if native(pairs, n, limit, result) == limit:
            return [items[i] for i in result]
    return heapq.nlargest(limit, items, key=lambda x:x.get("upload", 0)+x.get("download", 0))
