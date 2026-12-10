"""RFC 9562 time-ordered UUIDv7 generator for B-tree index locality."""

import os
import time
import uuid


def uuid7() -> uuid.UUID:
    """Generate a time-ordered UUIDv7 value."""
    timestamp_ms = time.time_ns() // 1_000_000
    rand_bytes = bytearray(os.urandom(10))

    # 48-bit big-endian Unix epoch milliseconds
    ts_bytes = timestamp_ms.to_bytes(6, byteorder="big")

    # Set version = 7 (0b0111) in high nibble of byte 6
    rand_bytes[0] = (rand_bytes[0] & 0x0F) | 0x70
    # Set RFC 4122/9562 variant (0b10xx) in byte 8 (rand_bytes[2])
    rand_bytes[2] = (rand_bytes[2] & 0x3F) | 0x80

    raw = ts_bytes + bytes(rand_bytes)
    return uuid.UUID(bytes=raw)
