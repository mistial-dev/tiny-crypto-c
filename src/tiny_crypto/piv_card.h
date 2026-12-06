/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Card identifiers from the card-authentication certificate: FASC-N, card
 * UUID and cardholder UUID in the subjectAltName, per PIV, TWIC, PIV-I, or
 * CIV profile.
 * Standards: FIPS 201-3, SP 800-73-5 Part 1, TWIC Part 2 v5/v11, FPKI PIV-I
 * Certificate and CRL Profiles v1.3, Smart Card Alliance CIV White Paper.
 * Configuration: TC_ENABLE_PIV_OBJECTS.
 * Contracts: docs/api.md, including its size_t work units. */
#ifndef TINY_CRYPTO_PIV_CARD_H_
#define TINY_CRYPTO_PIV_CARD_H_
#include <tiny_crypto/piv_oid.h>
#include <tiny_crypto/tlv.h>
#ifdef __cplusplus
extern "C" {
#endif

/* The TWIC profiles require TC_ENABLE_TWIC. Readers built without it return
 * ARGUMENT for them. TC_PIVI_CARD and TC_CIV_CARD use the SP 800-73 PIV card
 * application with UUID-based card identification. */
typedef enum {
  TC_PIV_CARD,
  TC_TWIC_LEGACY_CARD,
  TC_TWIC_NEXGEN_CARD,
  TC_PIVI_CARD,
  TC_CIV_CARD
} TC_PIV_card_profile;

typedef struct {
  TC_bytes fascn, fascn_oid, uuid_urn, cardholder_uuid_urn;
} TC_PIV_card_identifiers;

#if TC_ENABLE_PIV_OBJECTS
/* Read the FASC-N and card UUID from the DER GeneralNames value of a Card
 * Authentication certificate's subjectAltName (SP 800-73-5 Part 1 sections
 * 3.1.4 and 3.4.1, TWIC Part 2 v5 section 6).
 * - PIV requires a PIV FASC-N and a version 1, 4 or 5 RFC 4122 UUID.
 * - PIV-I requires a single urn:uuid SAN name of one of those versions.
 * - CIV requires a UUID of one of those versions, with an optional PIV FASC-N.
 * - TWIC profiles require a FASC-N and accept either registered OID. TWIC
 *   Legacy accepts a nil or absent UUID. NEXGEN requires a UUID that encodes
 *   the FASC-N.
 * At most one FASC-N and one urn:uuid URI are allowed. A present FASC-N
 * must decode with TC_FASCN_read. Profiles other than PIV-I skip other names.
 * Spans borrow subject_alt_name. subject_alt_name, limits, frames, work and
 * out must be disjoint.
 *
 * Work: a 10-unit storage check, the framing scan, twice each name's bytes,
 * the FASC-N OID bytes, URI prefixes, UUID text, 25 units for the FASC-N and
 * 16 units for a NEXGEN UUID check.
 * Returns OK with out written. ARGUMENT for NULL limits, work or out, an
 * unknown profile or overlap, with all state unchanged. LIMIT for exhausted
 * limits, frames or work. INVALID for bad framing, an empty sequence, a
 * missing required identifier, a repeated or foreign-OID FASC-N, a bad or
 * extra UUID, or a mismatch with the selected profile. out changes only on
 * OK. Frames and work are provisional on failure. */
TC_TLV_result TC_PIV_card_identifiers_read(TC_bytes subject_alt_name, TC_PIV_card_profile profile,
                                           const TC_TLV_limits* limits, TC_TLV_frames frames,
                                           size_t* work, TC_PIV_card_identifiers* out);

/* Compare identifiers from a successful read with a CHUID's 25-byte FASC-N
 * and 16-byte GUID. UUID-only identifiers bind by GUID. When the certificate
 * carries a FASC-N, compare it too, and treat an absent card UUID as nil.
 * The inputs may overlap each other. work and matched must be disjoint from
 * them and from each other.
 *
 * Work: one unit per storage comparison, 41 units, and the UUID text length.
 * Returns OK and writes matched as 1 when the required comparisons pass and
 * 0 otherwise. ARGUMENT for NULL arguments, incorrect CHUID field lengths,
 * or overlap, with work and matched unchanged. INVALID for a malformed
 * certificate FASC-N span, bad UUID text, or a view with neither identifier.
 * LIMIT for exhausted work. Errors leave matched unchanged. */
TC_TLV_result TC_PIV_card_identifiers_match(const TC_PIV_card_identifiers* identifiers,
                                            TC_bytes fascn, TC_bytes guid, size_t* work,
                                            int* matched);

#if TC_ENABLE_TWIC
/* TWIC Part 3 section 4.4.4 reader policy for a Card Authentication
 * certificate: require the signed FASC-N and allow an absent UUID. The
 * selected TWIC profile validates any UUID present. Ownership, work, status
 * and failure behavior match TC_PIV_card_identifiers_read. ARGUMENT also
 * covers profiles outside TWIC. */
TC_TLV_result TC_TWIC_card_identifiers_read(TC_bytes subject_alt_name, TC_PIV_card_profile profile,
                                            const TC_TLV_limits* limits, TC_TLV_frames frames,
                                            size_t* work, TC_PIV_card_identifiers* out);
#endif

/* Read identifiers from a PIV Authentication certificate (SP 800-73-5 Part 1
 * sections 3.1.3, 3.4.1 and 3.4.2). card_guid is the 16-byte Card UUID from
 * the authenticated CHUID. The SAN may carry the Card UUID and a Cardholder
 * UUID in either order. Exactly one UUID must equal card_guid, and the
 * optional Cardholder UUID must be version 4. Only the PIV FASC-N OID is
 * accepted. card_guid is copied at entry. Spans borrow subject_alt_name.
 * Work, status and failure behavior match TC_PIV_card_identifiers_read.
 * ARGUMENT also covers a card_guid without 16 bytes, and INVALID covers a
 * SAN without exactly one UUID equal to card_guid. */
TC_TLV_result TC_PIV_authentication_identifiers_read(TC_bytes subject_alt_name, TC_bytes card_guid,
                                                     const TC_TLV_limits* limits,
                                                     TC_TLV_frames frames, size_t* work,
                                                     TC_PIV_card_identifiers* out);

#if TC_ENABLE_TWIC
/* Apply TWIC reader policy to a PIV Authentication certificate. Registered
 * PIV and TWIC FASC-N OIDs are accepted and the Card UUID may be absent. Any
 * UUIDs present follow the selection rules of
 * TC_PIV_authentication_identifiers_read, as do ownership, work, statuses and
 * failure behavior. */
TC_TLV_result TC_TWIC_authentication_identifiers_read(TC_bytes subject_alt_name, TC_bytes card_guid,
                                                      const TC_TLV_limits* limits,
                                                      TC_TLV_frames frames, size_t* work,
                                                      TC_PIV_card_identifiers* out);

/* Bind authenticated TWIC objects by their complete FASC-N. A card UUID in
 * the identifiers must also match the CHUID GUID. An absent one matches any
 * GUID. Ownership, work, statuses and failure behavior match
 * TC_PIV_card_identifiers_match. */
TC_TLV_result TC_TWIC_card_identifiers_match(const TC_PIV_card_identifiers* identifiers,
                                             TC_bytes fascn, TC_bytes guid, size_t* work,
                                             int* matched);
#endif
#endif

#ifdef __cplusplus
}
#endif
#endif
