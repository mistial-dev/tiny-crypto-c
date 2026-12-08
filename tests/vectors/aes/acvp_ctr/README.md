# NIST ACVP AES-CTR-1.0 test vectors

- Source: NIST ACVP-Server v1.1.0.38 (`gen-val/json-files/ACVP-AES-CTR-1.0/`),
  `https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.38/gen-val/json-files/ACVP-AES-CTR-1.0`.
- License: Public domain (U.S. Government work).
- Scope: 150 AFT vectors. The byte-oriented API runs 98 vectors: 32 AES-128,
  33 AES-192, and 33 AES-256. It skips 52 bit-granular payloads that cannot be
  represented by the API's byte spans. The runner checks these counts exactly.
