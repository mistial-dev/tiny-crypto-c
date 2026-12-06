# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the native archive and linked size of a bare-metal Rust probe."""

import argparse
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("archive", nargs="?", type=Path)
    parser.add_argument("--profile", choices=("aes128", "aes128-encrypt", "gcm-mixed", "kbkdf-counter", "hmac-drbg", "ctr-drbg", "rsa-public", "rsa-v15", "rsa-pss", "rsa-v15-prepared", "rsa-private"), default="aes128-encrypt")
    parser.add_argument("--tool-prefix", default="arm-none-eabi-")
    args = parser.parse_args()
    inspect_archive = args.profile in ("aes128", "aes128-encrypt")
    if inspect_archive and args.archive is None:
        parser.error("the AES-128 profile requires the native archive")
    inspected_file = args.archive if inspect_archive else args.image
    symbols = subprocess.check_output(
        [args.tool_prefix + "nm", "-g", "--defined-only", inspected_file], text=True,
    )
    if inspect_archive:
        expected = {
            "TC_ct_equal", "TC_secure_zero", "TC_AES_ctx_clear", "TC_AES_init",
            "TC_AES_key_ctx_clear", "TC_AES_key_init",
        }
        if any(prefix in symbols for prefix in ("tc_block_cbc_", "tc_block_ctr_", "tc_mac_")):
            raise SystemExit("archive contains unselected mode internals")
        binding_symbols = {
            line.rsplit(maxsplit=1)[-1] for line in symbols.splitlines()
            if " T tc_aes_binding_" in line
        }
        bindings = {"tc_aes_binding_key_init", "tc_aes_binding_encrypt_block"}
        if args.profile == "aes128":
            bindings.add("tc_aes_binding_decrypt_block")
        elif " T tc_aes_inverse_rounds" in symbols:
            raise SystemExit("AES-128 encrypt-only archive contains the inverse cipher")
        if bindings != binding_symbols:
            raise SystemExit(f"archive bindings differ: extra {binding_symbols - bindings}, missing {bindings - binding_symbols}")
        required = expected
        flash_limit = 4096
    elif args.profile == "gcm-mixed":
        expected = {
            "TC_ct_equal", "TC_secure_zero", "TC_AES_GCM_aad_update", "TC_AES_GCM_ctx_clear",
            "TC_AES_GCM_decrypt", "TC_AES_GCM_decrypt_short_tag", "TC_AES_GCM_encrypt",
            "TC_AES_GCM_encrypt_finish", "TC_AES_GCM_encrypt_short_tag", "TC_AES_GCM_encrypt_update",
        }
        required = {"TC_AES_GCM_decrypt", "TC_AES_GCM_encrypt"}
        if " T tc_gcm_mixed_probe" not in symbols:
            raise SystemExit("mixed GCM entry point is missing")
        flash_limit = 8192
    elif args.profile == "kbkdf-counter":
        required = {"TC_KBKDF_fixed_input", "TC_KBKDF_HMAC_SHA256_counter"}
        expected = required | {"TC_ct_equal", "TC_secure_zero"}
        if " T tc_kbkdf_counter_probe" not in symbols:
            raise SystemExit("KBKDF counter entry point is missing")
        flash_limit = 8192
    elif args.profile == "rsa-public":
        required = {"TC_RSA_raw_public", "TC_RSA_public_work"}
        expected = required | {"TC_ct_equal", "TC_secure_zero"}
        if " T tc_rsa_public_probe" not in symbols:
            raise SystemExit("RSA public entry point is missing")
        flash_limit = 8192
    elif args.profile == "rsa-v15":
        required = {"TC_RSA_encode_v15_work", "TC_RSA_encode_v15_digest"}
        expected = required | {"TC_ct_equal", "TC_secure_zero"}
        if " T tc_rsa_v15_probe" not in symbols:
            raise SystemExit("RSA v1.5 encoder entry point is missing")
        flash_limit = 4096
    elif args.profile == "rsa-pss":
        required = {"TC_RSA_encode_pss_work", "TC_RSA_encode_pss_digest"}
        expected = required | {"TC_ct_equal", "TC_secure_zero"}
        if " T tc_rsa_pss_probe" not in symbols:
            raise SystemExit("RSA PSS encoder entry point is missing")
        flash_limit = 8192
    elif args.profile == "rsa-v15-prepared":
        required = {
            "TC_RSA_prepare_public_key", "TC_RSA_prepared_public_key_clear",
            "TC_RSA_prepared_public_work", "TC_RSA_verify_v15_prepared", "TC_RSA_public_work",
        }
        expected = required | {"TC_ct_equal", "TC_secure_zero"}
        if " T tc_rsa_v15_prepared_probe" not in symbols:
            raise SystemExit("Prepared RSA v1.5 entry point is missing")
        flash_limit = 8192
    elif args.profile == "rsa-private":
        required = {"TC_RSA_raw_private", "TC_RSA_private_work"}
        expected = required | {"TC_ct_equal", "TC_secure_zero"}
        if " T tc_rsa_private_probe" not in symbols:
            raise SystemExit("RSA private entry point is missing")
        flash_limit = 12288
    else:
        required = {"TC_DRBG_instantiate", "TC_DRBG_generate", "TC_DRBG_uninstantiate"}
        expected = required | {"TC_ct_equal", "TC_secure_zero", "TC_DRBG_reseed"}
        entry = f'tc_{args.profile.replace("-", "_")}_probe'
        if f" T {entry}" not in symbols:
            raise SystemExit(f"{entry} is missing")
        flash_limit = 8192
    public = {line.rsplit(maxsplit=1)[-1] for line in symbols.splitlines() if " T TC_" in line}
    if public - expected or required - public:
        raise SystemExit(f"{args.profile} symbols differ: extra {public - expected}, missing {required - public}")
    report = subprocess.check_output([args.tool_prefix + "size", args.image], text=True)
    flash_text, data, bss = map(int, report.splitlines()[1].split()[:3])
    if flash_text + data > flash_limit or data + bss != 0:
        raise SystemExit(f"{args.profile} probe exceeds {flash_limit} flash bytes or uses static RAM\n{report}")
    print(report, end="")


if __name__ == "__main__":
    main()
