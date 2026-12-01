"""Compacts a .kat file of kat_digest.c for the repository.

    python3 compact.py <.kat> <signature bytes>

A vector of kat_digest.c holds the message twice: in `msg` and as the first `mlen` bytes of
`sm` (crypto_sign writes the signature after the message). The message is the output of the
master DRBG, which the Rust tests replay, so the compact form keeps its SHA-256 and the signature
only:

    count, seed, mlen, msg_sha256, pk_sha256, sk_sha256, sig

The file is rewritten in place after checking `sm = msg ‖ sig` and `smlen = mlen + |sig|`.
"""

import hashlib
import sys


def main():
    path, sig_bytes = sys.argv[1], int(sys.argv[2])
    header, vectors, current = [], [], {}
    with open(path, encoding="ascii") as f:
        for line in f:
            line = line.strip()
            if line.startswith("#"):
                header.append(line)
                continue
            if not line:
                continue
            key, value = line.split(" = ", 1)
            if key == "count" and current:
                vectors.append(current)
                current = {}
            current[key] = value
    vectors.append(current)
    assert len(vectors) == 100
    out = header + [""]
    for v in vectors:
        msg, sm = bytes.fromhex(v["msg"]), bytes.fromhex(v["sm"])
        mlen, smlen = int(v["mlen"]), int(v["smlen"])
        assert len(msg) == mlen and smlen == mlen + sig_bytes and len(sm) == smlen
        assert sm[:mlen] == msg
        out += [
            f"count = {v['count']}",
            f"seed = {v['seed']}",
            f"mlen = {mlen}",
            f"msg_sha256 = {hashlib.sha256(msg).hexdigest()}",
            f"pk_sha256 = {v['pk_sha256']}",
            f"sk_sha256 = {v['sk_sha256']}",
            f"sig = {sm[mlen:].hex()}",
            "",
        ]
    with open(path, "w", encoding="ascii") as f:
        f.write("\n".join(out))


if __name__ == "__main__":
    main()
