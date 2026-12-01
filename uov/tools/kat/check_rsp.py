"""Checks that a .kat file of kat_digest.c agrees with a full .rsp file of PQCgenKAT_sign.c.

    python3 check_rsp.py <full .rsp> <.kat>

Every vector must have the same count, seed, mlen, msg, smlen and sm, and the digests of the
.kat file must be the SHA-256 of the pk and sk of the .rsp file.
"""

import hashlib
import sys


def parse(path):
    vectors, current = [], {}
    with open(path, encoding="ascii") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            key, value = line.split(" = ", 1)
            if key == "count" and current:
                vectors.append(current)
                current = {}
            current[key] = value.lower()
    if current:
        vectors.append(current)
    return vectors


def main():
    rsp, kat = parse(sys.argv[1]), parse(sys.argv[2])
    assert len(rsp) == len(kat) == 100, (len(rsp), len(kat))
    for r, k in zip(rsp, kat):
        for key in ("count", "seed", "mlen", "msg", "smlen", "sm"):
            assert r[key] == k[key], (r["count"], key)
        for key in ("pk", "sk"):
            digest = hashlib.sha256(bytes.fromhex(r[key])).hexdigest()
            assert digest == k[key + "_sha256"], (r["count"], key)
    print(f"{sys.argv[2]}: 100 vectors agree with {sys.argv[1]}")


if __name__ == "__main__":
    main()
