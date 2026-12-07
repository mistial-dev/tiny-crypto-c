# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the AES known-answer tests and inspect the native archive from each build."""

import argparse
import json
from pathlib import Path
import tomllib
from tempfile import TemporaryDirectory

from check_native_archive import assert_symbols, public_symbols, tested_archive_symbols


COMMON = {
    "TC_ct_equal", "TC_secure_zero", "TC_AES_ctx_clear", "TC_AES_init",
    "TC_AES_key_ctx_clear", "TC_AES_key_init",
}
GCM_ONESHOT = {"TC_AES_GCM_encrypt", "TC_AES_GCM_encrypt_short_tag"}
GCM_STREAM = {
    "TC_AES_GCM_init", "TC_AES_GCM_init_short_tag", "TC_AES_GCM_ctx_clear",
    "TC_AES_GCM_aad_update", "TC_AES_GCM_encrypt_update", "TC_AES_GCM_encrypt_finish",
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
    "cmac-generate": {
        "TC_AES_CMAC", "TC_AES_CMAC_short_tag", "TC_AES_CMAC_init", "TC_AES_CMAC_set_iv",
        "TC_AES_CMAC_update", "TC_AES_CMAC_final", "TC_AES_CMAC_ctx_clear",
    },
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


def verify_archive(feature, operation, symbols):
    assert_symbols(feature, public_symbols(symbols), COMMON | PUBLIC_OPERATIONS.get(operation, set()))
    binding = BINDING_OPERATIONS.get(operation)
    expected = {"tc_aes_binding_key_init", binding[0]} if binding else set()
    helpers = {name for name in symbols if name.startswith(("tc_aes_binding_", "tc_aes_iv_"))}
    assert_symbols(feature, helpers, expected)
    if binding:
        cores = {name for name in symbols if name.startswith("tc_block_")}
        assert_symbols(feature, cores, {binding[1]} if binding[1] else set())
    rounds = "tc_aes_inverse_rounds" if operation in INVERSE else "tc_aes_cipher_rounds"
    assert_symbols(feature, symbols & ROUNDS, {rounds})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--width", action="append", choices=WIDTHS, type=int)
    operations = (*PUBLIC_OPERATIONS, *BINDING_OPERATIONS)
    parser.add_argument("--operation", action="append", choices=operations)
    args = parser.parse_args()
    registry = Path(__file__).resolve().parents[2] / "bindings/rust/sys/capabilities.toml"
    capabilities = tomllib.loads(registry.read_text())["capabilities"]
    registered = {name for name, capability in capabilities.items()
                  if name.startswith("aes") and "aes_mode" in capability}
    assert_symbols("AES selector registry", registered,
                   {f"aes{width}-{operation}" for width in WIDTHS for operation in operations
                    if operation != "gcm-seal"})
    for width in WIDTHS:
        alias = f"aes{width}-gcm-seal"
        assert_symbols(alias, set(capabilities[alias]["includes"]),
                       {f"{alias}-oneshot", f"{alias}-stream"})
    for width in args.width or WIDTHS:
        for operation in args.operation or operations:
            feature = f"aes{width}-{operation}"
            print(feature, flush=True)
            if capabilities[feature].get("cargo", True):
                symbols = tested_archive_symbols(feature, "known_answers")
            else:
                with TemporaryDirectory() as temporary:
                    profile = Path(temporary) / "selection.toml"
                    profile.write_text("schema = 1\nselect = " + json.dumps([feature]) + "\n")
                    symbols = tested_archive_symbols("", "known_answers", profile=profile)
            verify_archive(feature, operation, symbols)


    if args.operation is None:
        selected = ["aes128-gcm-seal-oneshot", "aes192-gcm-seal-stream", "aes256-gcm-open"]
        with TemporaryDirectory() as temporary:
            profile = Path(temporary) / "selection.toml"
            profile.write_text("schema = 1\nselect = " + json.dumps(selected) + "\n")
            symbols = tested_archive_symbols("", "known_answers", profile=profile)
        assert_symbols("mixed GCM selectors", public_symbols(symbols),
                       COMMON | GCM_ONESHOT | GCM_STREAM | PUBLIC_OPERATIONS["gcm-open"])


if __name__ == "__main__":
    main()
