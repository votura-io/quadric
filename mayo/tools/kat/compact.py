"""Compacts a .rsp file of the MAYO package's KAT generator for the repository.

    python3 compact.py <.rsp> <signature bytes> > <.kat>

A vector of the .rsp file holds the message twice: in `msg` and as the last `mlen` bytes of `sm`
(MAYO's crypto_sign writes the signature first, then the message). The message is the output of
the master DRBG, which the Rust tests replay, and the public key takes up to 5554 bytes, so the
compact form keeps their SHA-256, the secret key (a seed of 24 to 40 bytes) and the signature:

    count, seed, mlen, msg_sha256, pk_sha256, sk, sig

after checking `sm = sig ‖ msg` and `smlen = |sig| + mlen`.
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
            current[key] = value.lower()
    vectors.append(current)
    assert len(vectors) == 100, len(vectors)
    out = header + [""]
    for i, v in enumerate(vectors):
        msg, sm = bytes.fromhex(v["msg"]), bytes.fromhex(v["sm"])
        mlen, smlen = int(v["mlen"]), int(v["smlen"])
        assert int(v["count"]) == i and mlen == 33 * (i + 1)
        assert len(msg) == mlen and smlen == sig_bytes + mlen and len(sm) == smlen
        assert sm[sig_bytes:] == msg
        out += [
            f"count = {v['count']}",
            f"seed = {v['seed']}",
            f"mlen = {mlen}",
            f"msg_sha256 = {hashlib.sha256(msg).hexdigest()}",
            f"pk_sha256 = {hashlib.sha256(bytes.fromhex(v['pk'])).hexdigest()}",
            f"sk = {v['sk']}",
            f"sig = {sm[:sig_bytes].hex()}",
            "",
        ]
    sys.stdout.write("\n".join(out))


if __name__ == "__main__":
    main()
