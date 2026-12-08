"""Compacts a .rsp file of the QR-UOV round-3 package
(KAT/kat_<prg>/<param>-<prg>/PQCsignKAT_32.rsp) for the repository.

    python3 compact.py <.rsp> <signature bytes> > tests/kat/<param>-<prg>.kat

A vector of the package holds the message twice, in `msg` and as the last `mlen` bytes of `sm`
(crypto_sign writes the signature before the message), and public keys of up to 174 KB. The
message is the output of the master DRBG, which the Rust tests replay, so the compact form keeps
the SHA-256 of the message, of the keys and of the signature:

    count, seed, mlen, msg_sha256, pk_sha256, sk_sha256, sig_sha256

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
            current[key] = value
    vectors.append(current)
    assert len(vectors) == 100
    out = header + [""]
    for v in vectors:
        msg, sm = bytes.fromhex(v["msg"]), bytes.fromhex(v["sm"])
        mlen, smlen = int(v["mlen"]), int(v["smlen"])
        assert len(msg) == mlen and smlen == sig_bytes + mlen and len(sm) == smlen
        assert sm[sig_bytes:] == msg
        digest = lambda h: hashlib.sha256(bytes.fromhex(h)).hexdigest()
        out += [
            f"count = {v['count']}",
            f"seed = {v['seed'].lower()}",
            f"mlen = {mlen}",
            f"msg_sha256 = {hashlib.sha256(msg).hexdigest()}",
            f"pk_sha256 = {digest(v['pk'])}",
            f"sk_sha256 = {digest(v['sk'])}",
            f"sig_sha256 = {hashlib.sha256(sm[:sig_bytes]).hexdigest()}",
            "",
        ]
    sys.stdout.write("\n".join(out))


if __name__ == "__main__":
    main()
