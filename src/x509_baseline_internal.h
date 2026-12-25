/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The CA/Browser Forum TLS Baseline Requirements profile behind
 * TC_X509_PATH_BASELINE_REQUIREMENTS. */
#ifndef TC_X509_BASELINE_INTERNAL_H_
#define TC_X509_BASELINE_INTERNAL_H_
#include <tiny_crypto/x509_path.h>
#include "x509_path_internal.h"

#if TC_ENABLE_X509_BASELINE_REQUIREMENTS
/* Apply the profile to a path that has passed every other check: input's
 * certificates, the target being the TLS server certificate, and anchor, the
 * record built from the root certificate. workspace supplies the OID and name
 * scratch of the extension pass. Inputs are borrowed, and work is charged.
 *
 * Returns OK, INVALID for a certificate that breaks a rule, UNSUPPORTED for an
 * anchor given as a name and key, which leaves the root rules unchecked, or
 * LIMIT when work, a parsing bound or workspace capacity runs out. */
TC_TLV_result tc_x509_baseline_check(const tc_x509_path_input* input,
                                     const TC_X509_store_anchor* anchor,
                                     const tc_x509_extension_workspace* workspace, size_t* work);
#endif
#endif
