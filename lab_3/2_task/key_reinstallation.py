#!/usr/bin/env python3
"""KRACK: recover the plaintext of frame 455 by exploiting CCMP keystream reuse with frame 206 (same PN = 0x10, same client).

Dependencies: none (standard library only).
Expected input files in the same folder:
  - ccmp_bodies.txt   : tshark export with "frame.number<TAB>data.data"
                        for frames 206 and 455.
  - expense-form.txt  : the attached expense form (known plaintext).

Usage:
  python3 krack_recover.py
"""

from typing import Dict, List, Tuple

FRAME_BEFORE: int = 206
FRAME_AFTER: int = 455
CCMP_HEADER_LEN: int = 8


def load_bodies(path: str) -> Dict[int, bytes]:
    """Read a tshark 'frame.number<TAB>data.data' export and return a dictionary {frame_number: encrypted_body}."""
    bodies: Dict[int, bytes] = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            num_str, hex_str = line.split("\t")
            bodies[int(num_str)] = bytes.fromhex(hex_str)
    return bodies


def printable_score(b: bytes) -> float:
    """Compute the fraction of printable bytes (ASCII 32-126, tab, LF, CR) in b."""
    return sum(1 for x in b if 32 <= x < 127 or x in (9, 10, 13)) / max(1, len(b))


def main() -> None:
    """Crib-drag the content of expense-form.txt over frame 206, apply the candidate keystream to frame 455, and print the recovered flag."""
    bodies: Dict[int, bytes] = load_bodies("ccmp_bodies.txt")
    c1: bytes = bodies[FRAME_BEFORE][CCMP_HEADER_LEN:]
    c2: bytes = bodies[FRAME_AFTER][CCMP_HEADER_LEN:]

    with open("expense-form.txt", "rb") as f:
        plain: bytes = f.read()

    candidates: Dict[str, bytes] = {"lf": plain, "crlf": plain.replace(b"\n", b"\r\n")}

    results: List[Tuple[float, str, int, bytes]] = []
    max_offset: int = min(len(c1), len(c2))
    for name, crib in candidates.items():
        for offset in range(max_offset):
            length: int = min(len(crib), len(c1) - offset, len(c2) - offset)
            if length < 20:
                continue
            keystream: bytes = bytes(a ^ b for a, b in zip(c1[offset:offset + length], crib[:length]))
            recovered: bytes = bytes(a ^ b for a, b in zip(c2[offset:offset + length], keystream))
            score: float = printable_score(recovered)
            if score > 0.9:
                results.append((score, name, offset, recovered))

    results.sort(reverse=True)
    if not results:
        return

    _, _, _, recovered = results[0]

    if b"netsec{" in recovered:
        start: int = recovered.index(b"netsec{")
        end: int = recovered.index(b"}", start) + 1
        print(recovered[start:end].decode())


if __name__ == "__main__":
    main()
