# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Use cases linked by tools/measure_embedded_sizes.py.

A case takes its program from code the repository already has: a public
example, a Flipper preset probe (ports/flipper/template/tc_probe.h), a board
benchmark body (tools/benchmark_cases.py) or an AVR resource profile
(tools/measure_avr_resources.py). The cases without such a program are written
here. main returns 0 on success."""
import ssl
from dataclasses import dataclass
from pathlib import Path

import benchmark_cases
import benchmark_report
import measure_avr_resources
from select_sources import PRESETS, enabled
from verify_cvc import tlv_iter

ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC = ROOT / "tests/vectors/x509/synthetic"


@dataclass(frozen=True)
class Case:
    """One measured program.

    label        row name in the report.
    program      returns the C text of the entry file.
    selection    TC_ macro choices for CMake source selection, or None.
    definitions  TC_ macro definitions for a build of every source, as the
                 benchmark and AVR tools build. Used when selection is None.
    sources      further repository files the program links.
    target       TINY_CRYPTO_TARGET name. The tool then builds and installs the
                 library with CMake and compiles the program against it.
    runnable     False for a program that links and is never run."""
    label: str
    program: object
    selection: dict = None
    definitions: dict = None
    sources: tuple = ()
    target: str = None
    runnable: bool = True


def example(name):
    return lambda: (ROOT / "examples" / name).read_text()


def probe(preset, label):
    """The known-answer probe of a Flipper preset, with that preset's selection."""
    macro = "TC_PRESET_" + preset.upper().replace("-", "_")
    return Case(label, lambda: f'#define {macro} 1\n#include "tc_probe.h"\n'
                "int main(void) { return tc_probe() != TC_OK; }\n", selection=PRESETS[preset])


def benchmark(name, label):
    """A body of the Uno and Pico 2 benchmarks, with its definitions."""
    (body, flags), = [(body, flags) for case, body, flags in
                      benchmark_cases.FEATURES + benchmark_cases.RP2350_FEATURES if case == name]
    return Case(label, lambda: benchmark_report.host_source(body),
                definitions=benchmark_cases.definitions(flags))


def avr_definitions(profile):
    return dict(item.split("=", 1) for item in measure_avr_resources.PROFILES[profile][0])


def avr(profile, label, source=None):
    """An AVR resource profile: its inline body, or the example it measures."""
    body = measure_avr_resources.PROFILES[profile][1]
    program = example(source) if source else lambda: measure_avr_resources.SOURCE % body
    return Case(label, program, definitions=avr_definitions(profile))


def array(name, data):
    return f"static const uint8_t {name}[] = {{{','.join(map(str, data))}}};\n"


def pem(path):
    """DER of the first certificate in a synthetic PEM file."""
    text = (SYNTHETIC / path).read_text()
    end = "-----END CERTIFICATE-----"
    return ssl.PEM_cert_to_DER_cert(text[text.index("-----BEGIN"):text.index(end)] + end)


def der(data):
    """(encoded, contents) of each DER element in data."""
    return [(data[start:end], data[value:end]) for _, start, value, end in tlv_iter(data)]


def rsa_certificate(path):
    """TBSCertificate, modulus, exponent and signature of an RSA self-signed
    certificate (RFC 5280 section 4.1, RFC 8017 appendix A.1.1)."""
    (_, certificate), = der(pem(path))
    tbs, _, signature = der(certificate)
    spki = der(tbs[1])[6]  # version, serial, algorithm, issuer, validity, subject, key
    bits = der(spki[1])[1][1]
    (_, key), = der(bits[1:])  # skip the unused-bit count of the BIT STRING
    modulus, exponent = (item[1].lstrip(b"\0") for item in der(key))
    return tbs[0], modulus, exponent, signature[1][1:]


def rsa_verify():
    tbs, modulus, exponent, signature = rsa_certificate("algorithms/root_rsa2048_sha256.pem")
    constants = (array("tbs", tbs) + array("modulus", modulus) + array("exponent", exponent)
                 + array("signature", signature))
    return """#include <tiny_crypto/hash.h>
#include <tiny_crypto/rsa.h>
""" + constants + """
/* Verify the self-signature of a certificate (RFC 8017 section 8.2.2). */
int main(void)
{
  static TC_RSA_word words[TC_RSA_VERIFY_WORKSPACE_WORDS(2048)];
  static uint8_t digest[32];
  const TC_RSA_workspace workspace = {words, sizeof words / sizeof words[0]};
  const TC_RSA_public_key key = {{modulus, sizeof modulus}, {exponent, sizeof exponent}};
  const TC_RSA_v15_options options = {TC_HASH_SHA256};
  TC_work_budget work = {UINT32_MAX};
  if (TC_SHA256_digest((TC_bytes){tbs, sizeof tbs}, digest) != TC_OK)
    return 1;
  return TC_RSA_verify_v15_digest(&key, &options, (TC_bytes){digest, sizeof digest},
                                  (TC_bytes){signature, sizeof signature}, &workspace,
                                  &work) != TC_RSA_OK;
}
"""


def x509_path():
    """Check a certificate chain with examples/x509_client.c."""
    constants = "".join(array(name, pem(f"chains/deep/{name}.pem"))
                        for name in ("intermediate_4", "intermediate_5", "leaf"))
    return """#include "x509_client.h"
#include <tiny_crypto/x509_crypto.h>
""" + constants + """
/* Anchor: intermediate_4. Path: intermediate_5 and the leaf, all P-256 with
 * SHA-256. The evaluation time is fixed inside their validity periods. */
int main(void)
{
  static TC_TLV_frame frames[16];
  static TC_bytes oids[16];
  static TC_X509_certificate issuer;
  static TC_ECDSA_workspace ec;
  static uint64_t arena[1024];
  static TC_X509_path_report report;
  static const TC_X509_time at = {2027, 1, 1, 0, 0, 0};
  const TC_TLV_limits limits = {.max_input = 4096, .max_value = 4096,
                                .max_elements = 256, .max_depth = 16};
  const TC_X509_workspace parser = {{frames, 16}, oids, 16};
  size_t bytes = 0;
  if (TC_X509_read((TC_bytes){intermediate_4, sizeof intermediate_4}, &limits, &parser,
                   &issuer) != TC_TLV_OK ||
      example_client_workspace_size(&bytes) != TC_OK || bytes > sizeof arena)
    return 1;
  const TC_X509_trust_anchor anchor = {issuer.subject, issuer.public_key};
  const TC_X509_native_workspace native = {.ec = &ec, .signature_work = 1000000};
  const TC_X509_signature_provider provider = TC_X509_native_provider(&native);
  const TC_bytes chain[] = {{intermediate_5, sizeof intermediate_5}, {leaf, sizeof leaf}};
  return example_check_client_certificate(chain, 2, &anchor, &at, &provider, 10000000,
                                          (TC_buffer){(uint8_t*)arena, bytes},
                                          &report) != TC_X509_PATH_VALID;
}
"""


def piv_card_check():
    """The calls of a PIV card read and check. The transport and trust source
    are stubs, so the program is linked and never run."""
    return """#include <tiny_crypto/piv_card_check.h>
#include <tiny_crypto/piv_catalog.h>
#include <tiny_crypto/validation.h>
#include <tiny_crypto/x509_crypto.h>
static TC_status transmit(void* context, TC_bytes command, TC_buffer response, size_t* length)
{
  (void)context; (void)command; (void)response; *length = 0; return TC_ERROR;
}
int main(void)
{
  static TC_PIV_link link;
  static TC_PIV_inventory inventory;
  static TC_PIV_object objects[TC_PIV_CATALOG_PIV_OBJECTS];
  static TC_PIV_card_check_workspace workspace;
  static TC_PIV_card_report report;
  static TC_validation_context context;
  static TC_validation_options options;
  static TC_validation_trust trust;
  static TC_CMS_credential_workspace cms_workspace;
  static TC_X509_native_workspace native;
  static TC_X509_store_array anchors;
  static TC_X509_store_source source;
  static uint8_t scratch[TC_APDU_SHORT_COMMAND_MAX_BYTES], response[256], pool[256];
  const TC_PIV_link_options link_options = {{TC_APDU_SHORT, 0, 64, 0, 0}, TC_PIV_CONTACT, 0};
  TC_PIV_application application;
  size_t work = 1000000;
  if (TC_PIV_link_init(&link, (TC_APDU_transport){transmit, 0}, &link_options,
                       (TC_buffer){scratch, sizeof scratch}) != TC_PIV_OK ||
      TC_PIV_select(&link, TC_PIV_APPLICATION_PIV, 0,
                    (TC_buffer){response, sizeof response}, &application) != TC_PIV_OK)
    return 1;
  inventory.objects = objects;
  inventory.capacity = TC_PIV_CATALOG_PIV_OBJECTS;
  if (TC_PIV_inventory_read(&link, 0, (TC_buffer){pool, sizeof pool}, &work,
                            &inventory) != TC_PIV_OK)
    return 1;
  options.signatures = TC_X509_native_provider(&native);
  if (TC_X509_store_array_source(&anchors, &source) != TC_TLV_OK)
    return 1;
  trust.certificates = &source;
  if (TC_validation_context_init(&trust, &options, &cms_workspace, &context) != TC_OK)
    return 1;
  const TC_PIV_card_check_request request = {&inventory, &link, TC_PIV_CARD, &context,
                                             &context, 0, {0, 0}, 0, 0, TC_CHUID_PROFILE_PIV};
  const TC_PIV_result result = TC_PIV_card_check(&request, &workspace, &work, &report);
  TC_PIV_link_clear(&link);
  return result != TC_PIV_OK;
}
"""


P256_SIGNED_IMAGE = PRESETS["p256-verify"] | enabled(
    "TC_ENABLE_SHA256", "TC_SHA256_PUBLIC", "TC_SHA256_PUBLIC_ONESHOT")
X509_P256 = P256_SIGNED_IMAGE | enabled(
    "TC_ENABLE_TLV", "TC_ENABLE_DER", "TC_ENABLE_X509", "TC_ENABLE_X509_CERTIFICATE",
    "TC_ENABLE_X509_PUBLIC_KEY", "TC_ENABLE_X509_EXTENSIONS", "TC_ENABLE_X509_NAMES",
    "TC_ENABLE_X509_SIGNATURE", "TC_ENABLE_X509_NATIVE_PROVIDER", "TC_ENABLE_X509_TIME",
    "TC_ENABLE_X509_PATH", "TC_X509_EXPOSE_CERTIFICATE_READ")
RSA2048_VERIFY = enabled(
    "TC_ENABLE_SHA256", "TC_SHA256_PUBLIC", "TC_SHA256_PUBLIC_ONESHOT", "TC_ENABLE_RSA",
    "TC_RSA_ENABLE_USE", "TC_RSA_ENABLE_2048") | {"TC_RSA_VERIFY_V15_SHA256_BITS": "r2048"}

CASES = {
    "empty": Case("Empty program (startup only)", lambda: "int main(void) { return 0; }\n",
                  selection={}),
    "sha256": benchmark("SHA-256", "SHA-256"),
    "sha256-hmac": probe("sha256-hmac", "SHA-256 and HMAC-SHA-256 (`sha256-hmac`)"),
    "hkdf-sha256": Case("HKDF-SHA-256 (`examples/hkdf.c`)", example("hkdf.c"),
                        selection=PRESETS["hkdf-sha256"]),
    "aes128-ecb": probe("aes128-ecb", "AES-128 ECB (`aes128-ecb`)"),
    "aes128-cmac": probe("aes128-cmac", "AES-128 CMAC (`aes128-cmac`)"),
    "aes128-gcm": benchmark("AES-128 GCM, bitwise GHASH", "AES-128 GCM, bitwise GHASH"),
    "hmac-drbg": avr("drbg_hmac_sha256", "HMAC-DRBG with SHA-256"),
    "p256-verify": probe("p256-verify", "ECDSA P-256 verify (`p256-verify`)"),
    "p256-ecdh": benchmark("ECDH P-256, native limbs", "ECDH P-256, public key and shared secret"),
    "signed-image": Case("Signed image check, P-256 (`examples/signed_image.c`)",
                         example("signed_image.c"), selection=P256_SIGNED_IMAGE),
    "rsa2048-verify": Case("RSA-2048 PKCS #1 v1.5 verify", rsa_verify,
                           selection=RSA2048_VERIFY),
    "desfire": probe("desfire", "DESFire primitives (`desfire`)"),
    "scp03": avr("scp03_s8", "SCP03 host and card (`examples/scp03_exchange.c`)",
                 "scp03_exchange.c"),
    "osdp-sc": avr("osdp_sc", "OSDP Secure Channel (`examples/osdp_sc_exchange.c`)",
                   "osdp_sc_exchange.c"),
    "piv-sm": benchmark("PIV SM CS2 handshake and message",
                        "PIV secure messaging CS2, handshake and message"),
    "x509-p256": Case("X.509 path validation, P-256 (`examples/x509_client.c`)", x509_path,
                      selection=X509_P256, sources=("examples/x509_client.c",)),
    "x509-p256-ascii": Case("The same, comparing ASCII names only (`TC_X509_NAME_UNICODE=0`)",
                            x509_path, selection=X509_P256 | {"TC_X509_NAME_UNICODE": "OFF"},
                            sources=("examples/x509_client.c",)),
    "piv-card-check": Case("PIV card read and check (`piv` target)", piv_card_check,
                           target="piv", runnable=False),
}
