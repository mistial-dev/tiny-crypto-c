# AES-EAX test vectors

The Wycheproof EAX tests read `aes_eax_test.json` from the shared Wycheproof
tree in `../../wycheproof/testvectors_v1/`, described in
`../../wycheproof/README.md`.

The RFC-style vectors in the EAX tests are from M. Bellare, P. Rogaway, and
D. Wagner, *The EAX Mode of Operation*, ePrint 2003/069, Appendix G:
<https://eprint.iacr.org/2003/069>. The paper states that the EAX work is
placed in the **public domain** and is free and unencumbered for all uses.

`eax_prime_c12_22.json` holds the four AES-128 test vectors of section V of
*EAX' Cipher Mode* (Moise, Beroset, Phinney and Burns, May 2011), the NIST
submission that reproduces ANSI C12.22-2008 Annex I. In that document the field
labelled "Plaintext" is the authenticated header (`cleartext` here) and the field
labelled "Cleartext" is the encrypted payload (`msg` here).

Run `python3 tools/verify_eax_prime_vectors.py` from the repository root to
check the file with OpenSSL's AES-128 implementation.

## Checksums

`SHA256SUMS` lists the SHA-256 of every file here, and
`tests/test_vector_manifests.py` checks them.
