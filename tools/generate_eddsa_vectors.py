#!/usr/bin/env python3
# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Write the Ed25519 and Ed448 verification vectors under tests/vectors/eddsa.

rfc8032.vectors holds the pure Ed25519 and Ed448 test vectors of RFC 8032
sections 7.1 and 7.4, read from a copy of the RFC text. The private keys in the
RFC are dropped. edge_cases.vectors holds encodings and group elements that
implementations treat differently. It is computed here from the curve
equations and fixed scalars, so the output is the same on every run.

One record per line: algorithm public_key message signature context verdict id.
Byte strings are hexadecimal and "-" is the empty string.

    python3 tools/generate_eddsa_vectors.py --rfc8032 /path/to/rfc8032.txt
"""

import argparse
import hashlib
from pathlib import Path
import re

from acvp_results import text

OUTPUT = Path(__file__).resolve().parents[1] / "tests/vectors/eddsa"
# https://www.rfc-editor.org/rfc/rfc8032.txt
RFC8032_SHA256 = "ed63657ff389301282b169b0abde9b5dd2c7e4d524fdfa5da6ff3094fc93c4c3"


class Curve:
    """Affine twisted Edwards arithmetic for a x^2 + y^2 = 1 + d x^2 y^2."""

    def __init__(self, name, p, a, d, order, cofactor, length, base_y, base_sign):
        self.name, self.p, self.a, self.d = name, p, a % p, d % p
        self.order, self.cofactor, self.length = order, cofactor, length
        self.base = self.decode(self.encode_y(base_y, base_sign))

    def encode_y(self, y, sign):
        return (y | sign << (8 * self.length - 1)).to_bytes(self.length, "little")

    def encode(self, point):
        return self.encode_y(point[1], point[0] & 1)

    def recover_x(self, y):
        p = self.p
        u, v = (y * y - 1) % p, (self.d * y * y - self.a) % p
        square = u * pow(v, p - 2, p) % p
        if p % 4 == 3:
            x = pow(square, (p + 1) // 4, p)
        else:
            x = pow(square, (p + 3) // 8, p)
            if x * x % p != square:
                x = x * pow(2, (p - 1) // 4, p) % p
        return x if x * x % p == square else None

    def decode(self, data):
        value = int.from_bytes(data, "little")
        sign = value >> (8 * self.length - 1)
        y = value & ((1 << (8 * self.length - 1)) - 1)
        if y >= self.p:
            return None
        x = self.recover_x(y)
        if x is None or (x == 0 and sign):
            return None
        return (self.p - x if x & 1 != sign else x, y)

    def add(self, first, second):
        p = self.p
        (x1, y1), (x2, y2) = first, second
        t = self.d * x1 * x2 * y1 * y2 % p
        return ((x1 * y2 + x2 * y1) * pow(1 + t, p - 2, p) % p,
                (y1 * y2 - self.a * x1 * x2) * pow(1 - t, p - 2, p) % p)

    def multiply(self, scalar, point):
        result = (0, 1)
        while scalar:
            if scalar & 1:
                result = self.add(result, point)
            point = self.add(point, point)
            scalar >>= 1
        return result

    def torsion(self):
        """All points whose order divides the cofactor, identity first."""
        for y in range(2, 1000):
            x = self.recover_x(y)
            if x is None:
                continue
            generator = self.multiply(self.order, (x, y))
            if self.multiply(self.cofactor // 2, generator) != (0, 1):
                return [self.multiply(i, generator) for i in range(self.cofactor)]
        raise AssertionError("No torsion generator")

    def challenge(self, encoded_r, key, message, context):
        if self.name == "ed25519":
            digest = hashlib.sha512(encoded_r + key + message).digest()
        else:
            prefix = b"SigEd448" + bytes([0, len(context)]) + context
            digest = hashlib.shake_256(prefix + encoded_r + key + message).digest(114)
        return int.from_bytes(digest, "little") % self.order


ED25519 = Curve(
    "ed25519", 2**255 - 19, -1, -121665 * pow(121666, -1, 2**255 - 19),
    2**252 + 27742317777372353535851937790883648493, 8, 32,
    4 * pow(5, -1, 2**255 - 19) % (2**255 - 19), 0)
ED448 = Curve(
    "ed448", 2**448 - 2**224 - 1, 1, -39081,
    2**446 - 13818066809895115352007386748515426880336692474882178609894547503885, 4, 57,
    int("29881921007848149267601793044393067343754404015408024209592824137233"
        "1506189835876003536878655418784733982303233503462500531545062832660"), 0)


def record(curve, key, message, signature, context, verdict, name):
    return " ".join((curve.name, text(key), text(message), text(signature), text(context),
                     verdict, name))


def scalar_bytes(curve, value):
    return value.to_bytes(curve.length, "little")


def find_message(curve, encoded_r, key, context, wanted):
    """First counter message whose challenge satisfies wanted."""
    for counter in range(10000):
        message = counter.to_bytes(4, "big")
        if wanted(curve.challenge(encoded_r, key, message, context)):
            return message
    raise AssertionError("No message found")


def edge_records(curve):
    order, cofactor, length = curve.order, curve.cofactor, curve.length
    identity = (0, 1)
    base = curve.base
    assert curve.multiply(order, base) == identity
    secret, nonce = 0x1234567890abcdef, 0xfedcba0987654321
    public = curve.multiply(secret, base)
    key = curve.encode(public)
    r_point = curve.multiply(nonce, base)
    r = curve.encode(r_point)
    message = b"tiny-crypto EdDSA edge cases"
    context = b""

    def sign(encoded_r, encoded_key, text_, context_=b"", r_scalar=nonce):
        k = curve.challenge(encoded_r, encoded_key, text_, context_)
        return encoded_r + scalar_bytes(curve, (r_scalar + k * secret) % order)

    def add(name, key_, message_, signature, verdict, context_=b""):
        records.append(record(curve, key_, message_, signature, context_, verdict, name))

    records = []
    good = sign(r, key, message)
    s = int.from_bytes(good[length:], "little")
    add("valid", key, message, good, "valid")
    add("empty-message", key, b"", sign(r, key, b""), "valid")
    add("s-plus-order", key, message, r + scalar_bytes(curve, s + order), "invalid")
    add("s-equals-order", key, message, r + scalar_bytes(curve, order), "invalid")
    add("s-high-bit", key, message, good[:-1] + bytes([good[-1] | 0x80]), "invalid")
    add("other-message", key, message + b".", good, "invalid")

    # R = B and S = 1 satisfy the equation whenever [k]A is the identity, so a
    # verifier that admits a small-order key accepts these forgeries.
    forged_r = curve.encode(base)
    forged = forged_r + scalar_bytes(curve, 1)
    torsion = curve.torsion()
    assert len(set(torsion)) == cofactor
    for index, point in enumerate(torsion):
        encoded = curve.encode(point)
        found = find_message(curve, forged_r, encoded, context,
                             lambda k: curve.multiply(k, point) == identity)
        add(f"small-order-key-{index}", encoded, found, forged, "invalid")

    # Non-canonical encodings of the identity, again with the forgery.
    top = 1 << (8 * length - 1)
    add("key-negative-zero", curve.encode_y(1, 1), message, forged, "invalid")
    add("key-negative-zero-order-2", curve.encode_y(curve.p - 1, 1), message, forged, "invalid")
    add("key-y-equals-p", curve.p.to_bytes(length, "little"), message, forged, "invalid")
    add("key-y-is-p-plus-1", (curve.p + 1).to_bytes(length, "little"), message, forged, "invalid")
    add("key-all-ones", (2 * top - 1).to_bytes(length, "little"), message, forged, "invalid")
    off_curve = next(y for y in range(2, 1000) if curve.recover_x(y) is None)
    add("key-off-curve", curve.encode_y(off_curve, 0), message, forged, "invalid")

    # A key with a torsion component. The cofactorless equation accepts exactly
    # the messages whose challenge clears it.
    mixed_point = curve.add(public, torsion[1])
    mixed = curve.encode(mixed_point)
    cleared = find_message(curve, r, mixed, context, lambda k: k % cofactor == 0)
    add("mixed-order-key-cleared", mixed, cleared, sign(r, mixed, cleared), "valid")
    kept = find_message(curve, r, mixed, context, lambda k: k % cofactor == 1)
    add("mixed-order-key-kept", mixed, kept, sign(r, mixed, kept), "invalid")

    # R carries torsion: the cofactored equation accepts, the cofactorless does not.
    torsion_r = curve.encode(curve.add(r_point, torsion[1]))
    add("torsion-r", key, message, sign(torsion_r, key, message), "invalid")

    zero_r = curve.encode(identity)
    add("identity-r", key, message, sign(zero_r, key, message, r_scalar=0), "valid")
    for name, encoded in (("r-negative-zero", curve.encode_y(1, 1)),
                          ("r-y-is-p-plus-1", (curve.p + 1).to_bytes(length, "little"))):
        add(name, key, message, sign(encoded, key, message, r_scalar=0), "invalid")

    if curve.name == "ed448":
        # RFC 8032 section 5.2.3: bits 448 to 454 of an encoding belong to y.
        padded = key[:-1] + bytes([key[-1] | 1])
        # Signed over the padded key, so only the encoding check rejects it.
        add("key-padding-bit", padded, message, sign(r, padded, message), "invalid")
        padded_r = r[:-1] + bytes([r[-1] | 1])
        add("r-padding-bit", key, message, sign(padded_r, key, message), "invalid")
        long_context = bytes(range(255))
        signature = sign(r, key, message, long_context)
        add("context-255", key, message, signature, "valid", long_context)
        add("context-missing", key, message, signature, "invalid")
        add("context-other", key, message, signature, "invalid", long_context[:-1] + b"\x00")
    return records


def rfc_records(path):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != RFC8032_SHA256:
        raise SystemExit("Unexpected RFC 8032 text")
    body = data.decode("ascii")
    records = []
    for start, end, curve, count in (("7.1.", "7.2.", ED25519, 5), ("7.4.", "7.5.", ED448, 9)):
        section = re.split(rf"^{re.escape(start)}  Test", body, flags=re.M)[-1]
        section = re.split(rf"^{re.escape(end)}  Test", section, flags=re.M)[0]
        section = re.sub(r"^(Josefsson|RFC 8032).*$|\f", "", section, flags=re.M)
        blocks = re.split(r"^ *-----", section, flags=re.M)[1:]
        # A bare row of dashes closes each section.
        blocks = [block for block in blocks if block.partition("\n")[0].strip()]
        if len(blocks) != count:
            raise SystemExit(f"Expected {count} vectors in section {start} got {len(blocks)}")
        for block in blocks:
            title, _, rest = block.partition("\n")
            fields, label = {}, None
            for line in map(str.strip, rest.splitlines()):
                if line.endswith(":"):
                    label = line.split(" (")[0].rstrip(":")
                    fields[label] = ""
                elif label and re.fullmatch(r"[0-9a-f]+", line):
                    fields[label] += line
            key = bytes.fromhex(fields["PUBLIC KEY"])
            message = bytes.fromhex(fields["MESSAGE"])
            signature = bytes.fromhex(fields["SIGNATURE"])
            context = bytes.fromhex(fields.get("CONTEXT", ""))
            declared = re.search(r"MESSAGE \(length (\d+) byte", rest)
            if int(declared[1]) != len(message) or len(signature) != 2 * curve.length:
                raise SystemExit(f"Truncated vector {title}")
            name = "rfc8032-" + re.sub(r"[^A-Za-z0-9]+", "-", title).strip("-")
            records.append(record(curve, key, message, signature, context, "valid", name))
    return records


def write(name, source, records):
    header = ["# SPDX-FileCopyrightText: Mistial Dev",
              "# SPDX-License-Identifier: GPL-2.0-or-later",
              f"# {source}. Written by tools/generate_eddsa_vectors.py."]
    (OUTPUT / name).write_text("\n".join(header + records) + "\n", encoding="ascii")
    print(f"{name}: {len(records)} records")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rfc8032", type=Path, required=True, help="RFC 8032 text file")
    args = parser.parse_args()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    write("rfc8032.vectors", "RFC 8032 sections 7.1 and 7.4", rfc_records(args.rfc8032))
    write("edge_cases.vectors", "Constructed from the curve equations",
          edge_records(ED25519) + edge_records(ED448))


if __name__ == "__main__":
    main()
