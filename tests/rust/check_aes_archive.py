# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the AES known-answer tests and inspect the native archive from each build."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tomllib
from tempfile import TemporaryDirectory

from check_native_archive import (
    EAX_PRIME, SHORT_TAGS, assert_symbols, gated, join, public_symbols, short_tag_cases,
    tested_archive_symbols,
)


COMMON = {
    "TC_ct_equal", "TC_secure_zero", "TC_AES_ctx_clear", "TC_AES_init",
    "TC_AES_key_ctx_clear", "TC_AES_key_init",
}
GCM_ONESHOT = {"TC_AES_GCM_encrypt", "TC_AES_GCM_encrypt_short_tag"}
GCM_STREAM = {
    "TC_AES_GCM_init", "TC_AES_GCM_init_short_tag", "TC_AES_GCM_ctx_clear",
    "TC_AES_GCM_aad_update", "TC_AES_GCM_encrypt_update", "TC_AES_GCM_encrypt_finish",
}
CMAC_ONESHOT = {"TC_AES_CMAC", "TC_AES_CMAC_short_tag"}
CMAC_STREAM = {
    "TC_AES_CMAC_init", "TC_AES_CMAC_set_iv", "TC_AES_CMAC_update", "TC_AES_CMAC_final",
    "TC_AES_CMAC_ctx_clear",
}
PUBLIC_OPERATIONS = {
    "gcm-seal": GCM_ONESHOT | GCM_STREAM,
    "gcm-seal-oneshot": GCM_ONESHOT,
    "gcm-seal-stream": GCM_STREAM,
    "gcm-open": {"TC_AES_GCM_decrypt", "TC_AES_GCM_decrypt_short_tag"},
    "ccm-seal": {"TC_AES_CCM_encrypt", "TC_AES_CCM_encrypt_short_tag"},
    "ccm-open": {"TC_AES_CCM_decrypt", "TC_AES_CCM_decrypt_short_tag"},
    "eax-seal": {"TC_AES_EAX_encrypt", "TC_AES_EAX_encrypt_short_tag"},
    "eax-open": {"TC_AES_EAX_decrypt", "TC_AES_EAX_decrypt_short_tag"},
    "eax-prime-seal": {"TC_AES_EAX_PRIME_encrypt"},
    "eax-prime-open": {"TC_AES_EAX_PRIME_decrypt"},
    "siv-seal": {"TC_AES_SIV_encrypt"},
    "siv-open": {"TC_AES_SIV_decrypt"},
    "kw-wrap": {"TC_AES_KW_wrap"},
    "kw-unwrap": {"TC_AES_KW_unwrap"},
    "kwp-wrap": {"TC_AES_KWP_wrap"},
    "kwp-unwrap": {"TC_AES_KWP_unwrap"},
    "cmac-generate": CMAC_ONESHOT | CMAC_STREAM,
    "cmac-generate-oneshot": CMAC_ONESHOT,
    "cmac-generate-stream": CMAC_STREAM,
    "cmac-verify": {"TC_AES_CMAC_verify", "TC_AES_CMAC_verify_short_tag"},
}
BINDING_OPERATIONS = {
    "block-encrypt": ("tc_aes_binding_encrypt_block", None),
    "block-decrypt": ("tc_aes_binding_decrypt_block", None),
    "cbc-encrypt": ("tc_aes_iv_cbc_encrypt", "tc_block_cbc_encrypt"),
    "cbc-decrypt": ("tc_aes_iv_cbc_decrypt", "tc_block_cbc_decrypt"),
    "ctr": ("tc_aes_iv_ctr_apply", "tc_block_ctr_crypt"),
    "ofb": ("tc_aes_iv_ofb_apply", "tc_block_ofb_crypt"),
}
INVERSE = {"block-decrypt", "cbc-decrypt", "kw-unwrap", "kwp-unwrap"}
ROUNDS = {"tc_aes_cipher_rounds", "tc_aes_inverse_rounds"}
WIDTHS = (128, 192, 256)
DYNAMIC_KEY = {"TC_AES_dynamic_key_init", "TC_AES_dynamic_key_clear"}
DYNAMIC_OPERATIONS = {
    "block-encrypt": {"TC_AES_dynamic_encrypt"},
    "block-decrypt": {"TC_AES_dynamic_decrypt"},
    "cbc-encrypt": {"TC_AES_dynamic_CBC_encrypt"},
    "cbc-decrypt": {"TC_AES_dynamic_CBC_decrypt"},
    "cmac-generate": {f"TC_AES_dynamic_CMAC_{name}" for name in ("init", "update", "final", "clear")},
    "cmac-verify": {"TC_AES_dynamic_CMAC_verify"},
}


def verify_archive(feature, operation, public, symbols):
    assert_symbols(feature, public_symbols(symbols), COMMON | public)
    binding = BINDING_OPERATIONS.get(operation)
    expected = {"tc_aes_binding_key_init", binding[0]} if binding else set()
    helpers = {name for name in symbols if name.startswith(("tc_aes_binding_", "tc_aes_iv_"))}
    assert_symbols(feature, helpers, expected)
    if binding:
        cores = {name for name in symbols if name.startswith("tc_block_")}
        assert_symbols(feature, cores, {binding[1]} if binding[1] else set())
    rounds = "tc_aes_inverse_rounds" if operation in INVERSE else "tc_aes_cipher_rounds"
    assert_symbols(feature, symbols & ROUNDS, {rounds})


def check_dynamic_archives(capabilities, widths):
    for width in WIDTHS:
        expected = {f"aes{width}-dynamic-{operation}" for operation in DYNAMIC_OPERATIONS}
        registered = {name for name in capabilities if name.startswith(f"aes{width}-dynamic-")}
        assert_symbols("dynamic AES selector registry", registered, expected)

    with TemporaryDirectory() as temporary:
        profile = Path(temporary) / "dynamic-aes.toml"

        def check(selections, doctest=False):
            selected = [f"aes{width}-dynamic-{operation}" for width, operation in selections]
            print(", ".join(selected), flush=True)
            profile.write_text("schema = 1\nselect = " + json.dumps(selected) + "\n")
            symbols = tested_archive_symbols("", "aes_dynamic", profile=profile)
            expected = COMMON | set().union(*(DYNAMIC_OPERATIONS[op] for _, op in selections))
            if any(op != "cmac-generate" for _, op in selections):
                expected |= DYNAMIC_KEY
            assert_symbols(selected, public_symbols(symbols), expected)
            rounds = {
                "tc_aes_inverse_rounds" if op.endswith("-decrypt") else "tc_aes_cipher_rounds"
                for _, op in selections
            }
            assert_symbols(selected, symbols & ROUNDS, rounds)
            if doctest:
                subprocess.run(
                    ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--doc"],
                    env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)}, check=True,
                )

        for width in widths:
            for operation in DYNAMIC_OPERATIONS:
                check([(width, operation)], doctest=width == 128 and operation in {
                    "block-encrypt", "cmac-generate", "cmac-verify",
                })
        check([(128, "block-encrypt"), (192, "block-decrypt"), (256, "cmac-verify")])
        check([(128, "cbc-encrypt"), (256, "cbc-decrypt"), (192, "cmac-generate")])

        # KW and CTR_DRBG keep their own schedules, even in a dynamic AES build.
        selected = ["aes128-dynamic-block-encrypt", "aes256-kw-wrap", "drbg-ctr-aes192-no-df"]
        print(", ".join(selected), flush=True)
        profile.write_text("schema = 1\nselect = " + json.dumps(selected) + "\n")
        symbols = tested_archive_symbols("", "aes_dynamic", profile=profile)
        assert_symbols(selected, {name for name in symbols if name.startswith("TC_AES_dynamic_")},
                       DYNAMIC_KEY | DYNAMIC_OPERATIONS["block-encrypt"])
        assert {"TC_AES_KW_wrap", "TC_DRBG_instantiate"} <= symbols, selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--width", action="append", choices=WIDTHS, type=int)
    operations = (*PUBLIC_OPERATIONS, *BINDING_OPERATIONS)
    parser.add_argument("--operation", action="append", choices=operations)
    parser.add_argument("--dynamic", action="store_true", help="Run only dynamic AES profiles")
    args = parser.parse_args()
    registry = Path(__file__).resolve().parents[2] / "bindings/rust/sys/capabilities.toml"
    capabilities = tomllib.loads(registry.read_text())["capabilities"]
    if args.dynamic:
        if args.operation:
            parser.error("--operation selects a fixed-width AES operation")
        check_dynamic_archives(capabilities, args.width or WIDTHS)
        return
    aliases = {"gcm-seal", "cmac-generate"}
    registered = {name for name, capability in capabilities.items()
                  if name.startswith("aes") and "aes_mode" in capability
                  and not capability["aes_mode"]["operation"].startswith("DYNAMIC_")}
    assert_symbols("AES selector registry", registered,
                   {f"aes{width}-{operation}" for width in WIDTHS for operation in operations
                    if operation not in aliases})
    for width in WIDTHS:
        for operation in sorted(aliases):
            alias = f"aes{width}-{operation}"
            assert_symbols(alias, set(capabilities[alias]["includes"]),
                           {f"{alias}-oneshot", f"{alias}-stream"})
    for width in args.width or WIDTHS:
        for operation in args.operation or operations:
            feature = f"aes{width}-{operation}"
            switch = EAX_PRIME if operation.startswith("eax-prime-") else ""
            exports = PUBLIC_OPERATIONS.get(operation, set())
            # Only an operation with a short-tag export needs the second build.
            cases = (short_tag_cases(switch, exports) if gated(SHORT_TAGS, exports)
                     else [(switch, exports)])
            for switches, public in cases:
                print(join(feature, switches), flush=True)
                if capabilities[feature].get("cargo", True):
                    symbols = tested_archive_symbols(join(feature, switches), "known_answers")
                else:
                    with TemporaryDirectory() as temporary:
                        profile = Path(temporary) / "selection.toml"
                        profile.write_text("schema = 1\nselect = " + json.dumps([feature]) + "\n")
                        symbols = tested_archive_symbols(switches, "known_answers", profile=profile)
                verify_archive(join(feature, switches), operation, public, symbols)


    if args.operation is None:
        mixed = {
            "GCM": (
                ["aes128-gcm-seal-oneshot", "aes192-gcm-seal-stream", "aes256-gcm-open"],
                GCM_ONESHOT | GCM_STREAM | PUBLIC_OPERATIONS["gcm-open"],
            ),
            "CMAC": (
                ["aes128-cmac-generate-oneshot", "aes192-cmac-generate-stream", "aes256-cmac-verify"],
                CMAC_ONESHOT | CMAC_STREAM | PUBLIC_OPERATIONS["cmac-verify"],
            ),
            "CMAC and KBKDF": (
                ["aes128-cmac-generate-oneshot", "kbkdf-cmac-aes192-counter"],
                CMAC_ONESHOT | {"TC_KBKDF_AES_CMAC_counter"},
            ),
        }
        for name, (selected, expected) in mixed.items():
            with TemporaryDirectory() as temporary:
                profile = Path(temporary) / "selection.toml"
                profile.write_text("schema = 1\nselect = " + json.dumps(selected) + "\n")
                for switches, public in short_tag_cases("", expected):
                    symbols = tested_archive_symbols(switches, "known_answers", profile=profile)
                    assert_symbols(join(f"mixed {name} selectors", switches),
                                   public_symbols(symbols), COMMON | public)

    if args.operation is None:
        check_dynamic_archives(capabilities, args.width or WIDTHS)


if __name__ == "__main__":
    main()
