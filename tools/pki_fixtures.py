# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Original encoding fixtures for parser tests and resource measurements."""


def tlv(tag, value):
    length = len(value)
    width = (length.bit_length() + 7) // 8
    encoded_length = bytes([length]) if length < 128 else bytes([128 + width]) + length.to_bytes(width, "big")
    return tag.to_bytes((tag.bit_length() + 7) // 8 or 1, "big") + encoded_length + value


def seq(*values):
    return tlv(0x30, b"".join(values))


def integer(value):
    """An INTEGER in its shortest form (X.690 section 8.3)."""
    magnitude = value if value >= 0 else ~value
    return tlv(2, value.to_bytes(magnitude.bit_length() // 8 + 1, "big", signed=True))


def oid(dotted):
    """An OBJECT IDENTIFIER from its dotted form (X.690 section 8.19)."""
    first, second, *rest = map(int, dotted.split("."))
    contents = bytearray()
    for arc in (first * 40 + second, *rest):
        group = [arc & 0x7f]
        while arc := arc >> 7:
            group.append(0x80 | arc & 0x7f)
        contents += bytes(reversed(group))
    return tlv(6, bytes(contents))


def elements(data):
    """Split DER contents into (tag, encoded, value) triples. One-byte tags."""
    result = []
    while data:
        tag, length, header = data[0], data[1], 2
        if length & 0x80:
            header += length & 0x7f
            length = int.from_bytes(data[2:header], "big")
        result.append((tag, data[:header + length], data[header:header + length]))
        data = data[header + length:]
    return result


def name(value=b"Example", tag=0x0c):
    return seq(tlv(0x31, seq(tlv(6, bytes.fromhex("550403")), tlv(tag, value))))


def extension(oid, value, critical=None):
    flag = b"" if critical is None else tlv(1, bytes([critical]))
    return seq(tlv(6, bytes.fromhex(oid)), flag, tlv(4, value))


def certificate(issuer=None, subject=None, extensions=None, key_kind="rsa", bits=12, signature_algorithm=None,
                validity=None, public_key_algorithm=None):
    algorithm = signature_algorithm if signature_algorithm is not None else seq(tlv(6, bytes.fromhex("2a864886f70d01010b")), tlv(5, b""))
    if key_kind == "rsa":
        key_algorithm = seq(tlv(6, bytes.fromhex("2a864886f70d010101")), tlv(5, b""))
        modulus = b"\x0c\xa1" if bits == 12 else b"\x00\x80" + b"\x11" * (bits // 8 - 1)
        key = seq(tlv(2, modulus), tlv(2, b"\x01\x00\x01" if bits > 12 else b"\x11"))
    elif key_kind == "ec":
        curve = "2a8648ce3d030107" if bits == 256 else "2b81040022"
        key_algorithm = seq(tlv(6, bytes.fromhex("2a8648ce3d0201")), tlv(6, bytes.fromhex(curve)))
        key = b"\x04" + b"\x11" * (bits // 4)
    else:
        raise ValueError(key_kind)
    spki = seq(key_algorithm if public_key_algorithm is None else public_key_algorithm,
               tlv(3, b"\x00" + key))
    tbs = seq(tlv(0xa0, tlv(2, b"\x02")), tlv(2, b"\x01"), algorithm,
              name() if issuer is None else issuer,
              seq(tlv(0x17, b"240101000000Z"), tlv(0x17, b"300101000000Z")) if validity is None else validity,
              name() if subject is None else subject, spki,
              b"" if extensions is None else tlv(0xa3, seq(*extensions)))
    return seq(tbs, algorithm, tlv(3, b"\x00\x01"))


def benchmark_certificate(key_kind, bits):
    return certificate(key_kind=key_kind, bits=bits, extensions=[
        extension("551d13", seq()), extension("551d0f", tlv(3, b"\x07\x80"), 255)])


def benchmark_cms(payload, attached, distinct):
    """Two synthetic SignerInfos with real content digests and placeholder signatures."""
    import hashlib

    data = oid("1.2.840.113549.1.7.1")
    content = seq(data, tlv(0xa0, tlv(4, payload)) if attached else b"")
    signature = seq(oid("1.2.840.113549.1.1.1"), tlv(5, b""))
    algorithms, signers = set(), []
    for index, suffix in enumerate((1, 3 if distinct else 1), 1):
        algorithm = seq(oid(f"2.16.840.1.101.3.4.2.{suffix}"))
        algorithms.add(algorithm)
        digest = (hashlib.sha256 if suffix == 1 else hashlib.sha512)(payload).digest()
        attributes = [seq(oid("1.2.840.113549.1.9.3"), tlv(0x31, data)),
                      seq(oid("1.2.840.113549.1.9.4"), tlv(0x31, tlv(4, digest)))]
        signers.append(seq(integer(3), tlv(0x80, bytes([index])), algorithm,
                           tlv(0xa0, b"".join(sorted(attributes))), signature, tlv(4, bytes(1))))
    envelope = seq(integer(3), tlv(0x31, b"".join(sorted(algorithms))), content,
                   tlv(0x31, b"".join(sorted(signers))))
    return seq(oid("1.2.840.113549.1.7.2"), tlv(0xa0, envelope))


def benchmark_crl(entries):
    algorithm = seq(oid("1.2.840.113549.1.1.11"), tlv(5, b""))
    issued = tlv(0x17, b"260101000000Z")
    revoked = seq(*(seq(integer(serial), issued) for serial in range(1, entries + 1)))
    tbs = seq(integer(1), algorithm, name(), issued, revoked)
    return seq(tbs, algorithm, tlv(3, b"\x00\x01"))


def uuid4(first):
    """16 bytes counting from first, with the RFC 4122 variant and version 4 bits."""
    value = bytearray(range(first, first + 16))
    value[6] = 0x40 | (value[6] & 0x0f)
    value[8] = 0x80 | (value[8] & 0x3f)
    return bytes(value)


def chuid(unsigned=False):
    if unsigned:
        return tlv(0x53, tlv(0x30, bytes(range(25))) + tlv(0x34, bytes(range(16))) +
                   tlv(0x35, b"20301231") + tlv(0xfe, b""))
    # SP 800-73-5 Part 1 sections 3.4.1 and 3.4.2: a version 4 GUID and
    # Cardholder UUID satisfy the PIV profile.
    return tlv(0x53, tlv(0x30, bytes(range(25))) + tlv(0x34, uuid4(0)) +
               tlv(0x35, b"20301231") + tlv(0x36, uuid4(16)) +
               tlv(0x3e, seq()) + tlv(0xfe, b""))


def cvc(bits=256, public_key=None, issuer=None, subject=None, role=0):
    if bits not in (256, 384):
        raise ValueError("PIV SM CVC requires P-256 or P-384")
    if public_key is None:
        public_key = b"\x04" + b"\x11" * (bits // 4)
    if len(public_key) != 1 + bits // 4 or public_key[0] != 4:
        raise ValueError("Expected an uncompressed public key of the selected width")
    issuer = bytes(range(8)) if issuer is None else issuer
    subject = bytes(range(16)) if subject is None else subject
    if len(issuer) != 8 or len(subject) not in (8, 16) or role not in (0, 0x12):
        raise ValueError("Invalid PIV SM CVC identity or role")
    curve = "2a8648ce3d030107" if bits == 256 else "2b81040022"
    signature_oid = "2a864886f70d01010b" if role == 0x12 else (
        "2a8648ce3d040302" if bits == 256 else "2a8648ce3d040303")
    key = tlv(0x7f49, tlv(6, bytes.fromhex(curve)) + tlv(0x86, public_key))
    algorithm = seq(tlv(6, bytes.fromhex(signature_oid)), tlv(5, b"") if role == 0x12 else b"")
    signature_value = b"\x01" if role == 0x12 else seq(tlv(2, b"\x01"), tlv(2, b"\x01"))
    signature = seq(algorithm, tlv(3, b"\x00" + signature_value))
    return tlv(0x7f21, tlv(0x5f29, b"\x80") + tlv(0x42, issuer) +
               tlv(0x5f20, subject) + key + tlv(0x5f4c, bytes([role])) +
               tlv(0x5f37, signature))


def c_array(data, variable="data"):
    return f"const uint8_t {variable}[] = {{" + ",".join(f"0x{byte:02x}" for byte in data) + "}; "


def eac_key(kind="ec", domain=True):
    if kind == "rsa":
        return tlv(0x7f49, tlv(6, bytes.fromhex("04007f00070202020102")) +
                   tlv(0x81, b"\x80" + b"\x11" * 255) + tlv(0x82, b"\x01\x00\x01"))
    parameters = (tlv(0x81, b"\xff" * 32) + tlv(0x82, b"\x01") + tlv(0x83, b"\x01") +
                  tlv(0x84, b"\x04" + b"\x11" * 64) + tlv(0x85, b"\xff" * 32)) if domain else b""
    return tlv(0x7f49, tlv(6, bytes.fromhex("04007f00070202020203")) + parameters +
               tlv(0x86, b"\x04" + b"\x11" * 64))


def eac_certificate(kind="ec", domain=True):
    body = tlv(0x7f4e, tlv(0x5f29, b"\x00") + tlv(0x42, b"DETEST00001") + eac_key(kind, domain) +
               tlv(0x5f20, b"DETEST00001" if domain else b"DETERM00001") +
               tlv(0x7f4c, tlv(6, bytes.fromhex("04007f000703010202")) +
                   tlv(0x53, bytes([0xc0 if domain else 0, 0, 0, 0, 0]))) +
               tlv(0x5f25, bytes([2,6,0,1,0,1])) + tlv(0x5f24, bytes([3,0,0,1,0,1])))
    return tlv(0x7f21, body + tlv(0x5f37, b"\x01" * (256 if kind == "rsa" else 64)))


if __name__ == "__main__":
    import argparse
    from pathlib import Path
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--crl", action="store_true")
    args = parser.parse_args()
    if args.crl:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text("".join("static " + c_array(benchmark_crl(n), f"crl{n}") + "\n"
                                       for n in (8, 96)), encoding="utf-8")
        raise SystemExit
    cms = "TC_ENABLE_CMS && TC_SHA256_PUBLIC_ONESHOT && TC_SHA512_PUBLIC_ONESHOT"
    payload = bytes(range(256)) * 16
    fixtures = ((cms, "cms_payload", payload),
                (cms, "cms_attached_shared", benchmark_cms(payload, True, False)),
                (cms, "cms_attached_distinct", benchmark_cms(payload, True, True)),
                (cms, "cms_detached_shared", benchmark_cms(payload, False, False)),
                (cms, "cms_detached_distinct", benchmark_cms(payload, False, True)),
                ("TC_ENABLE_PIV_CHUID", "chuid", chuid()),
                ("TC_ENABLE_PIV_CHUID", "twic_unsigned", chuid(unsigned=True)),
                ("TC_ENABLE_EAC_CVC", "eac_rsa", eac_certificate("rsa")),
                ("TC_ENABLE_EAC_CVC", "eac_ec", eac_certificate()),
                ("TC_ENABLE_EAC_CVC", "eac_inherited", eac_certificate(domain=False)),
                ("TC_ENABLE_EAC_CVC", "eac_domain", eac_key()),
                ("TC_ENABLE_PIV_CVC", "cvc", cvc()),
                ("TC_ENABLE_X509_PATH", "other_name", name(b"Other")),
                ("TC_ENABLE_X509_PATH", "unrelated", certificate(subject=name(b"Other"), bits=2048)),
                ("TC_ENABLE_X509", "rsa", benchmark_certificate("rsa", 2048)),
                ("TC_ENABLE_X509", "ec", benchmark_certificate("ec", 256)))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("/* Generated parser fixtures. */\n" + "".join(
        f"#if {flag}\nstatic " + c_array(data, "fixture_" + label) + "\n#endif\n"
        for flag, label, data in fixtures), encoding="utf-8")
