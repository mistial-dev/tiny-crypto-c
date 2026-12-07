# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise a downstream Cargo union and the application's allowlist."""

import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
CRATE = json.dumps(str(ROOT / "bindings/rust/safe"))


def package(root, name, dependencies, source, binary=False):
    root.mkdir()
    (root / "Cargo.toml").write_text(
        f'[package]\nname = "{name}"\nversion = "0.0.0"\nedition = "2021"\n'
        f'[dependencies]\n{dependencies}\n',
    )
    directory = root / "src"
    directory.mkdir()
    (directory / ("main.rs" if binary else "lib.rs")).write_text(source)


def main():
    with TemporaryDirectory(prefix="tc-rust-union-") as directory:
        root = Path(directory)
        for width, feature in [(128, "aes128"), (192, "aes192-block-decrypt")]:
            features = [feature]
            if width == 128:
                features.extend(["aes128-eax-seal", "aes128-gcm-seal", "aes128-cmac-generate",
                                 "des-block-encrypt", "des-ctr", "drbg-ctr-aes128-no-df",
                                 "rsa2048-pss-encode-sha256-mgf1-sha256"])
            else:
                features.append("iso9797-alg3-tdea2-method1-generate")
            source = (
                f"pub fn cipher() -> tiny_crypto_rust::block::Aes{width} {{\n"
                f"    tiny_crypto_rust::block::Aes{width}::new(&[0; {width // 8}]).unwrap()\n}}\n"
            )
            if width == 128:
                source += (
                    'pub fn des() -> tiny_crypto_rust::des::Des {\n'
                    '    tiny_crypto_rust::des::Des::new(b"DES test").unwrap()\n}\n'
                )
            package(
                root / f"consumer{width}", f"consumer{width}",
                f'tiny-crypto-rust = {{ path = {CRATE}, features = {json.dumps(features)} }}',
                source,
            )
        app = root / "app"
        package(
            app, "fixture",
            'consumer128 = { path = "../consumer128" }\n'
            'consumer192 = { path = "../consumer192" }\n'
            f'tiny-crypto-rust = {{ path = {CRATE} }}',
            'use tiny_crypto_rust::{Entropy, EntropyError, drbg::{ctr, Options, PredictionResistance}};\n'
            'struct FixtureEntropy;\n'
            'impl Entropy for FixtureEntropy {\n'
            '    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError> { bytes.fill(0x61); Ok(()) }\n'
            '}\n'
            'fn main() {\n'
            '    let mut block = [0; 16];\n'
            '    consumer128::cipher().encrypt_block(&mut block).unwrap();\n'
            '    consumer192::cipher().decrypt_block(&mut block).unwrap();\n'
            '    tiny_crypto_rust::block::Aes256::new(&[0; 32]).unwrap().encrypt_block(&mut block).unwrap();\n'
            '    tiny_crypto_rust::hash::Sha224::digest(&block).unwrap();\n'
            '    use tiny_crypto_rust::aead::{eax, eax_prime, siv};\n'
            '    eax::Aes128::new([0; 16]).seal_in_place(b"nonce", b"header", &mut block, eax::TagLength::FULL).unwrap();\n'
            '    eax_prime::Aes256::new([0; 32]).seal_in_place(b"header", &mut block).unwrap();\n'
            '    siv::Aes192::new([0; 48]).seal_in_place(&[siv::AssociatedData::new(b"header")], &mut block).unwrap();\n'
            '    tiny_crypto_rust::mac::hmac::Sha384::authenticate(&[0; 48], &block).unwrap();\n'
            '    tiny_crypto_rust::kdf::hkdf::Sha512::derive_into(b"salt", b"secret", b"key", &mut block).unwrap();\n'
            '    use tiny_crypto_rust::mac::cmac::{Aes128 as Cmac128, Aes192 as Cmac192};\n'
            '    let key = Cmac128::new([0; 16]);\n'
            '    let mut auth = key.authenticator().unwrap();\n'
            '    auth.update(&block).unwrap();\n'
            '    assert_eq!(auth.finalize().unwrap(), key.authenticate(&block).unwrap());\n'
            '    Cmac192::new([0; 24]).authenticate(&block).unwrap();\n'
            '    let mut legacy = *b"message!";\n'
            '    consumer128::des().encrypt_block(&mut legacy).unwrap();\n'
            '    consumer128::des().ctr(*b"test IV!").apply_in_place(&mut legacy).unwrap();\n'
            '    let key = tiny_crypto_rust::des::Tdea2Key::new(b"legacy test key!").unwrap();\n'
            '    key.cbc_inverse_encryptor(*b"test IV!").process_in_place(&mut legacy).unwrap();\n'
            '    key.cfb1_decryptor(*b"other IV").process_bits_in_place(&mut legacy, 12).unwrap();\n'
            '    use tiny_crypto_rust::mac::iso9797::alg3_tdea2::{Method1, Method2};\n'
            '    let legacy_key = b"legacy test key!";\n'
            '    assert_ne!(Method1::authenticate(legacy_key, &legacy).unwrap(),\n'
            '               Method2::authenticate(legacy_key, &legacy).unwrap());\n'
            '    let mut entropy = FixtureEntropy;\n'
            '    let mut ctr = ctr::Aes128::instantiate_without_df(&mut entropy, Options::default()).unwrap();\n'
            '    ctr.generate(&mut block, &[], PredictionResistance::Automatic).unwrap();\n'
            '    drop(ctr);\n'
            '    let mut ctr = ctr::Aes256::instantiate_with_df(&mut entropy, Options::default()).unwrap();\n'
            '    ctr.generate(&mut block, &[], PredictionResistance::Automatic).unwrap();\n'
            '    use tiny_crypto_rust::rsa::rsa3072::{pkcs1v15::Sha384 as RsaSha384, PreparedPublicKey};\n'
            '    assert!(RsaSha384::verify_workspace_words() > PreparedPublicKey::prepare_workspace_words());\n'
            '    use tiny_crypto_rust::rsa::pss::{Pss, Sha256, Sha384};\n'
            '    assert!(Pss::<256, Sha256, Sha256>::encode_work(32).is_ok());\n'
            '    assert!(Pss::<384, Sha256, Sha384>::encode_work(32).is_ok());\n'
            '    print!("{}", tiny_crypto_rust::BUILD_REPORT);\n}\n',
            binary=True,
        )
        config = root / "tiny-crypto.toml"
        selection = ('schema = 1\nselect = ["sha224", "aes256-block-encrypt", '
                     '"aes256-eax-prime-seal", "aes192-gcm-seal-oneshot", "aes192-cmac-generate-oneshot", '
                     '"aes192-siv-seal", "hmac-sha384-generate", '
                     '"hkdf-sha512-derive", "tdea2-cbc-encrypt-inverse", "tdea2-cfb1-decrypt", '
                     '"iso9797-alg3-tdea2-method2-generate", "drbg-ctr-aes256-df", '
                     '"rsa3072-pkcs1v15-verify-prepared-sha384", "rsa3072-pss-encode-sha256-mgf1-sha384"]\n')
        effective = {
            "aes128-block-decrypt", "aes128-block-encrypt", "aes192-block-decrypt",
            "aes256-block-encrypt", "sha224", "aes128-eax-seal", "aes256-eax-prime-seal",
            "aes128-gcm-seal-oneshot", "aes128-gcm-seal-stream", "aes192-gcm-seal-oneshot",
            "aes128-cmac-generate-oneshot", "aes128-cmac-generate-stream", "aes192-cmac-generate-oneshot",
            "aes192-siv-seal", "hmac-sha384-generate-oneshot", "hmac-sha384-generate-stream",
            "hkdf-sha512-derive",
            "des-block-encrypt", "des-ctr", "tdea2-cbc-encrypt-inverse", "tdea2-cfb1-decrypt",
            "iso9797-alg3-tdea2-method1-generate", "iso9797-alg3-tdea2-method2-generate",
            "drbg-ctr-aes128-no-df", "drbg-ctr-aes256-df",
            "rsa3072-pkcs1v15-verify-prepared-sha384",
            "rsa2048-pss-encode-sha256-mgf1-sha256", "rsa3072-pss-encode-sha256-mgf1-sha384",
        }
        shorthand = effective - {"aes128-block-decrypt", "aes128-block-encrypt",
                                 "aes128-gcm-seal-oneshot", "aes128-gcm-seal-stream",
                                 "aes192-gcm-seal-oneshot", "aes128-cmac-generate-oneshot",
                                 "aes128-cmac-generate-stream", "aes192-cmac-generate-oneshot",
                                 "hmac-sha384-generate-oneshot", "hmac-sha384-generate-stream"} | {
            "aes128", "aes128-gcm-seal", "aes192-gcm-seal", "aes128-cmac-generate", "aes192-cmac-generate",
            "hmac-sha384-generate",
        }
        config.write_text(selection + f"allow = {json.dumps(sorted(shorthand))}\n")
        environment = dict(os.environ, TINY_CRYPTO_CONFIG=str(config))
        command = ["cargo", "run", "--offline", "--quiet", "--manifest-path", str(app / "Cargo.toml")]
        report = json.loads(subprocess.check_output(command, env=environment, text=True))
        assert set(report["capabilities"]) == effective, report
        widths = report["aes_operation_widths"]
        assert widths["BLOCK_ENCRYPT"] == [128, 256], report
        assert widths["BLOCK_DECRYPT"] == [128, 192], report
        assert widths["EAX_SEAL"] == [128] and widths["EAX_OPEN"] == [], report
        assert widths["EAX_PRIME_SEAL"] == [256] and widths["EAX_PRIME_OPEN"] == [], report
        assert widths["SIV_SEAL"] == [192] and widths["SIV_OPEN"] == [], report
        assert widths["GCM_SEAL_ONESHOT"] == [128, 192] and widths["GCM_SEAL_STREAM"] == [128], report
        assert widths["CMAC_GENERATE_ONESHOT"] == [128, 192] and widths["CMAC_GENERATE_STREAM"] == [128], report
        assert widths["DRBG_CTR_DF"] == [256] and widths["DRBG_CTR_NO_DF"] == [128], report
        assert {name: widths for name, widths in report["rsa_use_bits"].items() if widths} == {
            "VERIFY_V15_PREPARED_SHA384": [3072],
        }, report
        assert {name: pairs for name, pairs in report["rsa_padding_pairs"].items() if pairs} == {
            "PSS_ENCODE_2048_PAIRS": ["sha256-mgf1-sha256"],
            "PSS_ENCODE_3072_PAIRS": ["sha256-mgf1-sha384"],
        }, report
        des_keys = report["des_operation_key_bytes"]
        assert des_keys["BLOCK_ENCRYPT"] == [8] and des_keys["BLOCK_DECRYPT"] == [], report
        assert des_keys["CBC_ENCRYPT_INVERSE"] == [16] and des_keys["CBC_ENCRYPT"] == [], report
        assert des_keys["CTR"] == [8] and des_keys["OFB"] == [], report
        assert des_keys["CFB1_DECRYPT"] == [16] and des_keys["CFB1_ENCRYPT"] == [], report
        iso_masks = report["iso9797_padding_masks"]
        assert {name: mask for name, mask in iso_masks.items() if mask} == {
            "ALG3_TDEA2_GENERATE": 6,
        }, report
        assert "TC_AES_ENABLE_DYNAMIC" not in report["native_switches"], report
        assert {"TC_HMAC_SHA384_GENERATE_ONESHOT", "TC_HMAC_SHA384_GENERATE_STREAM"} <= set(
            report["native_switches"]
        ), report
        assert {"TC_SHA384_PUBLIC", "TC_HMAC_SHA384_VERIFY"}.isdisjoint(report["native_switches"]), report
        assert "TC_HKDF_SHA512_DERIVE" in report["native_switches"], report
        for omitted in ("TC_SHA512_PUBLIC", "TC_HMAC_SHA512_GENERATE_ONESHOT", "TC_HMAC_SHA512_GENERATE_STREAM",
                        "TC_HMAC_SHA512_VERIFY",
                        "TC_HKDF_SHA512_EXTRACT", "TC_HKDF_SHA512_EXPAND", "TC_HKDF_SHA384_DERIVE"):
            assert omitted not in report["native_switches"], report

        config.write_text(selection + f"allow = {json.dumps(sorted(effective))}\n")
        expanded = json.loads(subprocess.check_output(command, env=environment, text=True))
        assert report == expanded, expanded

        allowed = effective - {"aes128-block-decrypt"}
        config.write_text(selection + f"allow = {json.dumps(sorted(allowed))}\n")
        denied = subprocess.run(command, env=environment, capture_output=True, text=True)
        assert denied.returncode and 'outside manifest allowlist: ["aes128-block-decrypt"]' in denied.stderr, denied

        for leaf in ("aes128-gcm-seal-stream", "aes128-cmac-generate-stream", "hmac-sha384-generate-stream"):
            allowed = effective - {leaf}
            config.write_text(selection + f"allow = {json.dumps(sorted(allowed))}\n")
            denied = subprocess.run(command, env=environment, capture_output=True, text=True)
            assert denied.returncode and f"outside manifest allowlist: {json.dumps([leaf])}" in denied.stderr, denied

        # A shorthand selected through TOML still requires permission for
        # both operations, even when the Cargo dependencies only need one.
        alias_selection = selection.replace('"aes256-block-encrypt"', '"aes256"')
        config.write_text(alias_selection + f"allow = {json.dumps(sorted(effective))}\n")
        denied = subprocess.run(command, env=environment, capture_output=True, text=True)
        assert denied.returncode and 'outside manifest allowlist: ["aes256-block-decrypt"]' in denied.stderr, denied
        config.write_text(alias_selection + f"allow = {json.dumps(sorted(effective | {'aes256-block-decrypt'}))}\n")
        expanded = json.loads(subprocess.check_output(command, env=environment, text=True))
        assert expanded["aes_operation_widths"]["BLOCK_DECRYPT"] == [128, 192, 256], expanded

        app_source = app / "src/main.rs"
        app_source.write_text(app_source.read_text().replace(
            "Pss::<384, Sha256, Sha384>", "Pss::<256, Sha256, Sha384>"
        ))
        omitted = subprocess.run(command, env=environment, capture_output=True, text=True)
        assert omitted.returncode and "error[E0599]" in omitted.stderr and "encode_work" in omitted.stderr, omitted
    print("Cargo union and application allowlist passed")


if __name__ == "__main__":
    main()
