/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * CRL-based revocation for a validated path: dependency nodes, their
 * resolution order, and TC_X509_path_check_revocation. */
#include <tiny_crypto/x509.h>
#if TC_X509_NEEDS_CRL_RESOLVE
#include "x509_path_internal.h"
#include "pki_internal.h"
#include "internal.h"
#include "x509_time_internal.h"
#include "x509_strength_internal.h"
#include "x509_revocation_internal.h"
#include "pki_storage_internal.h"
#include "pki_spans_internal.h"
#include "pki_status_internal.h"
#include "pki_identifier_internal.h"
#include "pki_extensions_internal.h"
#include "pki_source_internal.h"
#if TC_X509_NEEDS_OCSP_VERIFY
#include "x509_ocsp_internal.h"
#endif

TC_TLV_result tc_x509_crl_resolve_dependencies(TC_bytes target,
                                               tc_x509_crl_dependencies* dependencies,
                                               tc_x509_crl_node_evaluate evaluate, void* context,
                                               tc_x509_crl_held_path* path,
                                               TC_X509_crl_evidence* out)
{
  if (!dependencies || !dependencies->workspace || !dependencies->workspace->tree ||
      !dependencies->workspace->tree->work || !evaluate || !out)
    return TC_TLV_ARGUMENT;
  const tc_x509_crl_resolution_workspace* workspace = dependencies->workspace;
  size_t* work = workspace->tree->work;
  size_t root;
  TC_TLV_result result = tc_x509_crl_dependency_add(dependencies, target, work, &root);
  if (result != TC_TLV_OK)
    return result;
  const int relies = (int)workspace->nodes[root].status == TC_X509_CRL_NODE_GOOD_UNCOVERED;
  if (relies && workspace->uncovered_used)
    *workspace->uncovered_used = 1;
  if (relies || workspace->nodes[root].status == TC_X509_REVOCATION_GOOD) {
    /* A proven node already covers every revocation reason. */
    TC_X509_crl_evidence evidence = {0};
    evidence.reasons = TC_X509_CRL_ALL_REASONS;
    *out = evidence;
    return TC_TLV_OK;
  }
  if ((int)workspace->nodes[root].status == TC_X509_CRL_NODE_UNCOVERED)
    return TC_TLV_END;
  result =
      tc_x509_crl_nodes_resolve(workspace->nodes, workspace->node_capacity, &dependencies->count,
                                root, work, workspace->uncovered_used, evaluate, context, out);
  /* Keep nodes added by an unresolved target too. Their lookup links stay in
   * the table, and a later target of the held path (such as the member after
   * an OCSP delegate) must see them. LIMIT and ARGUMENT end the operation. */
  if (path && result != TC_TLV_LIMIT && result != TC_TLV_ARGUMENT)
    path->dependency_count = dependencies->count;
  return result;
}

TC_TLV_result tc_x509_crl_certificate_view(TC_bytes encoded, const TC_TLV_limits* limits,
                                           const TC_X509_path_workspace* validation, size_t* work,
                                           TC_X509_certificate* out)
{
  if (!validation || !work || !out)
    return TC_TLV_ARGUMENT;
  if (encoded.data && out->encoded.data == encoded.data && out->encoded.length == encoded.length)
    return TC_TLV_OK;
  TC_X509_workspace parser = tc_x509_path_parser(validation);
  const TC_TLV_result result = tc_pki_work_charge(work, encoded.length);
  return result == TC_TLV_OK ? tc_x509_read(encoded, limits, &parser, out) : result;
}

TC_TLV_result tc_x509_crl_dependency_read(const tc_x509_crl_dependencies* dependencies,
                                          size_t index, TC_X509_certificate* out)
{
  if (!dependencies || !dependencies->options || !dependencies->workspace || !out)
    return TC_TLV_ARGUMENT;
  const tc_x509_crl_resolution_workspace* workspace = dependencies->workspace;
  if (!workspace->tree || !workspace->tree->work || !workspace->validation || !workspace->nodes ||
      dependencies->count > workspace->node_capacity || index >= dependencies->count)
    return TC_TLV_ARGUMENT;
  return tc_x509_crl_certificate_view(workspace->nodes[index].certificate,
                                      &dependencies->options->parsing, workspace->validation,
                                      workspace->tree->work, out);
}

TC_TLV_result tc_x509_crl_dependency_add(tc_x509_crl_dependencies* dependencies,
                                         TC_bytes certificate, size_t* work, size_t* index)
{
  if (!dependencies || !dependencies->workspace || !work || !index ||
      (dependencies->write_count && !dependencies->writes))
    return TC_TLV_ARGUMENT;
  const tc_x509_crl_resolution_workspace* workspace = dependencies->workspace;
  TC_TLV_result result =
      tc_pki_storage_input(dependencies->writes, dependencies->write_count, certificate, work);
  if (result != TC_TLV_OK)
    return result;
  if (workspace->indexed_dependencies)
    return tc_x509_crl_dependency_find_indexed(workspace->nodes, workspace->node_capacity,
                                               &dependencies->count, certificate, work, index);
  return tc_x509_crl_dependency_find(workspace->nodes, workspace->node_capacity,
                                     &dependencies->count, certificate, work, index);
}

TC_X509_path_status tc_x509_crl_dependencies_check(void* context, const TC_X509_search_report* path,
                                                   const tc_x509_crl_selected* selected,
                                                   size_t* work)
{
  tc_x509_crl_dependencies* dependencies = context;
  if (!dependencies || !path || !work || !dependencies->options || !dependencies->workspace ||
      !dependencies->workspace->validation || !dependencies->anchor ||
      (dependencies->write_count && !dependencies->writes))
    return TC_X509_PATH_ERROR;
  const TC_X509_path_options* options = dependencies->options;
  if (path->anchor_index != dependencies->anchor_index)
    return TC_X509_PATH_ERROR;
  /* No current base/delta pair in scope: the scope result is END or INVALID,
   * and this CRL has no signer dependencies to establish. END then
   * marks the target without CRL evidence (RFC 5280 section 6.3.3 (a)). */
  if (!selected)
    return TC_X509_PATH_VALID;
  tc_x509_strength_guard guard;
  TC_X509_signature_result signature = tc_x509_crl_selected_anchor_check(
      selected, dependencies->anchor,
      tc_x509_strength_guard_bind(&guard, &options->signatures, options->flags), &options->parsing,
      &dependencies->workspace->validation->names, work);
  if (signature == TC_X509_SIGNATURE_LIMIT)
    return TC_X509_PATH_LIMIT;
  if (signature == TC_X509_SIGNATURE_ERROR)
    return TC_X509_PATH_ERROR;
  if (signature == TC_X509_SIGNATURE_VALID)
    return TC_X509_PATH_VALID;
  return tc_x509_crl_dependencies_path(path, dependencies->workspace, &dependencies->count,
                                       dependencies->writes, dependencies->write_count,
                                       dependencies->evaluating, work);
}

TC_TLV_result tc_x509_crl_path_resolve(const TC_bytes* chain, size_t count,
                                       tc_x509_crl_certificate_resolve resolve, void* context,
                                       int report_uncovered, TC_X509_revocation_report* out)
{
  TC_bytes storage;
  if (!chain || !count || !resolve || !out)
    return TC_TLV_ARGUMENT;
  TC_TLV_result result = tc_pki_storage_span(chain, count, sizeof *chain, &storage);
  if (result != TC_TLV_OK)
    return result;
  TC_X509_revocation_report proposed = {TC_X509_REVOCATION_GOOD, SIZE_MAX, {0}};
  size_t uncovered = SIZE_MAX;
  for (size_t i = 0; i < count; ++i) {
    /* The report holds each member's evidence, which spares a second copy. */
    proposed.evidence = (TC_X509_crl_evidence){0};
    TC_X509_revocation_status status = TC_X509_REVOCATION_UNDETERMINED;
    int exempt = 0;
    result = resolve(context, i, chain[i], &proposed.evidence, &exempt);
    if (result == TC_TLV_OK && exempt) {
      /* The first exempt member. A later revoked member replaces it. */
      if (proposed.status == TC_X509_REVOCATION_GOOD) {
        proposed.status = TC_X509_REVOCATION_NOT_AVAILABLE;
        proposed.certificate_index = i;
      }
      continue;
    }
    if (result == TC_RESULT_REVOCATION_UNKNOWN) {
      /* The first unknown member. It outranks an exempt one. */
      if (proposed.status != TC_X509_REVOCATION_UNKNOWN) {
        proposed.status = TC_X509_REVOCATION_UNKNOWN;
        proposed.certificate_index = i;
      }
      continue;
    }
    if (result == TC_TLV_OK)
      result = tc_x509_crl_evidence_status(&proposed.evidence, &status);
    else if (result == TC_TLV_END)
      result = TC_TLV_OK; /* No evidence: status stays UNDETERMINED. */
    if (result != TC_TLV_OK)
      return result;
    if (status == TC_X509_REVOCATION_UNDETERMINED) {
      if (!report_uncovered)
        return TC_TLV_UNSUPPORTED;
      if (uncovered == SIZE_MAX)
        uncovered = i;
      continue;
    }
    if (status == TC_X509_REVOCATION_REVOKED) {
      proposed.status = status;
      proposed.certificate_index = i;
      break;
    }
  }
  /* A revoked member outranks an unknown one, which outranks an uncovered one
   * (RFC 5280 section 6.3.3). An uncovered one outranks an exempt one. */
  if (proposed.status != TC_X509_REVOCATION_REVOKED &&
      proposed.status != TC_X509_REVOCATION_UNKNOWN && uncovered != SIZE_MAX)
    proposed = (TC_X509_revocation_report){TC_X509_REVOCATION_UNDETERMINED, uncovered, {0}};
  /* Only a revocation is reported with evidence. */
  if (proposed.status != TC_X509_REVOCATION_REVOKED)
    proposed.evidence = (TC_X509_crl_evidence){0};
  *out = proposed;
  return TC_TLV_OK;
}

/* Nonzero when a node other than root still awaits its status. */
static int crl_nodes_open(const TC_X509_revocation_node* nodes, size_t count, size_t root)
{
  for (size_t i = 0; i < count; ++i)
    if (i != root && nodes[i].status == TC_X509_REVOCATION_UNDETERMINED)
      return 1;
  return 0;
}

TC_TLV_result tc_x509_crl_nodes_resolve(TC_X509_revocation_node* nodes, size_t capacity,
                                        size_t* count, size_t root, size_t* work,
                                        uint8_t* uncovered_used, tc_x509_crl_node_evaluate evaluate,
                                        void* context, TC_X509_crl_evidence* out)
{
  if (!nodes || !count || !work || !evaluate || !out || *count > capacity || root >= *count)
    return TC_TLV_ARGUMENT;
  TC_TLV_result root_result = TC_TLV_UNSUPPORTED;
  /* A revoked root. Signers still open can add a revocation that is reported
   * in its place, so their nodes are resolved before it is published. The copy
   * spares another evaluation, which could exhaust work and lose the answer. */
  TC_X509_crl_evidence revoked = {0};
  for (;;) {
    const size_t previous_count = *count;
    size_t resolved = 0;
    for (size_t i = 0; i < *count; ++i) {
      /* Re-evaluate the root to recover its revocation reason and date. */
      if (i != root && nodes[i].status != TC_X509_REVOCATION_UNDETERMINED)
        continue;
      TC_X509_crl_evidence evidence = {0};
      int stop = 0;
      const size_t before_work = *work, before_count = *count;
      /* Measure what this node alone relies on, and keep the operation flag. */
      const uint8_t relied_before = uncovered_used ? *uncovered_used : 0;
      if (uncovered_used)
        *uncovered_used = 0;
      TC_TLV_result result = evaluate(context, i, &evidence, &stop);
      const uint8_t relies = uncovered_used ? *uncovered_used : 0;
      if (uncovered_used)
        *uncovered_used = relies | relied_before;
      if (*work > before_work) {
        *work = 0;
        return TC_TLV_ARGUMENT;
      }
      if (*count < before_count || *count > capacity)
        return TC_TLV_ARGUMENT;
      if (stop)
        return result == TC_TLV_OK ? TC_TLV_ARGUMENT : result;
      if (result == TC_TLV_ARGUMENT || result == TC_TLV_LIMIT)
        return result;
      if (result == TC_TLV_END) {
        /* No indexed CRL applies. That stays true for this operation. */
        nodes[i].status = (TC_X509_revocation_status)TC_X509_CRL_NODE_UNCOVERED;
        if (i == root)
          return TC_TLV_END;
        ++resolved;
        continue;
      }
      if (i == root)
        root_result = result;
      if (result != TC_TLV_OK)
        continue;
      TC_X509_revocation_status status;
      result = tc_x509_crl_evidence_status(&evidence, &status);
      if (result != TC_TLV_OK)
        return result;
      if (status == TC_X509_REVOCATION_UNDETERMINED)
        continue;
      const TC_X509_revocation_status node_status =
          relies && status == TC_X509_REVOCATION_GOOD
              ? (TC_X509_revocation_status)TC_X509_CRL_NODE_GOOD_UNCOVERED
              : status;
      if (i == root) {
        if (status != TC_X509_REVOCATION_REVOKED || !crl_nodes_open(nodes, *count, root)) {
          nodes[i].status = node_status;
          *out = evidence;
          return TC_TLV_OK;
        }
        revoked = evidence;
        continue;
      }
      nodes[i].status = node_status;
      ++resolved;
    }
    if (!resolved && *count == previous_count) {
      if (revoked.revocation.found) {
        nodes[root].status = TC_X509_REVOCATION_REVOKED;
        *out = revoked;
        return TC_TLV_OK;
      }
      return root_result == TC_TLV_INVALID ? TC_TLV_INVALID : TC_TLV_UNSUPPORTED;
    }
  }
}

TC_NOINLINE TC_TLV_result tc_x509_crl_prepare(const TC_X509_certificate* target,
                                              const tc_x509_crl_resolution* resolution,
                                              const tc_x509_crl_resolution_workspace* workspace,
                                              tc_x509_crl_held_path* path,
                                              TC_X509_crl_evidence* out,
                                              tc_x509_crl_prepared* prepared)
{
  static const TC_X509_certificate no_target = {0};
  if (!resolution || !workspace || !workspace->views || !resolution->candidates ||
      !!target == !!path || (target && (!out || !target->encoded.data || !target->encoded.length)))
    return TC_TLV_ARGUMENT;
  const tc_x509_crl_trust trust = {.source = resolution->source,
                                   .anchor_index = resolution->anchor_index,
                                   .options = resolution->options,
                                   .tree = workspace->tree,
                                   .validation = workspace->validation,
                                   .search = workspace->search,
                                   .time = resolution->time};
  const tc_pki_distribution_point fallback = {0};
  const tc_x509_crl_query query = {target ? target : &no_target, &fallback, 0};
  if (!tc_x509_crl_index_arguments(resolution->index, &query, &trust, &prepared->scratch) ||
      !x509_crl_delta_policy_valid(resolution->delta_policy) ||
      !x509_crl_order_policy_valid(resolution->order_policy))
    return TC_TLV_ARGUMENT;
  if (!workspace->node_capacity || workspace->state_capacity < resolution->index->count)
    return TC_TLV_LIMIT;
  if (workspace->scopes && workspace->scope_capacity < resolution->index->count)
    return TC_TLV_LIMIT;
  tc_x509_crl_extra_storage extra = {0};
  extra.count = path ? path->dependency_count : 0;
  if (extra.count > workspace->node_capacity)
    return TC_TLV_ARGUMENT;
  TC_TLV_result result = tc_pki_storage_span(workspace->nodes, workspace->node_capacity,
                                             sizeof *workspace->nodes, &extra.nodes_storage);
  if (result == TC_TLV_OK && out)
    result = tc_pki_storage_span(out, 1, sizeof *out, &extra.output_storage);
  if (result == TC_TLV_OK)
    result = tc_pki_storage_span(workspace->views, TC_X509_REVOCATION_VIEWS,
                                 sizeof *workspace->views, &extra.views_storage);
  if (result != TC_TLV_OK)
    return result;
  extra.inputs[CRL_EXTRA_RESOLUTION] = (TC_bytes){(const uint8_t*)resolution, sizeof *resolution};
  extra.inputs[CRL_EXTRA_WORKSPACE] = (TC_bytes){(const uint8_t*)workspace, sizeof *workspace};
  extra.nodes = workspace->nodes;
  prepared->resolution = resolution;
  prepared->workspace = workspace;
  prepared->path = path;
  prepared->pending = (TC_X509_crl_evidence){0};
  prepared->source_failed = 0;
  prepared->target = (TC_bytes){NULL, 0};
  prepared->blocked = TC_TLV_OK;
  prepared->listed = (TC_bytes){NULL, 0};
  const tc_x509_crl_scope_processing processing = {.index = resolution->index,
                                                   .delta_policy = resolution->delta_policy,
                                                   .order_policy = resolution->order_policy,
                                                   .query = &query,
                                                   .states = workspace->states,
                                                   .capacity = workspace->state_capacity,
                                                   .evidence = &prepared->pending,
                                                   .scopes = workspace->scopes,
                                                   .signer_cache = workspace->signer_cache};
  result = tc_x509_crl_scope_prepare(resolution->candidates, &processing, &trust, NULL, &extra,
                                     path, &prepared->scratch, prepared->writes);
  if (result != TC_TLV_OK)
    return result;
  for (size_t view = 0; view < TC_X509_REVOCATION_VIEWS; ++view)
    workspace->views[view] = (TC_X509_certificate){0};
  if (workspace->scopes) {
    result = tc_x509_crl_scopes_index(resolution->index, &resolution->options->parsing,
                                      workspace->tree, &workspace->validation->names,
                                      workspace->scopes, workspace->scope_capacity);
    if (result != TC_TLV_OK)
      return result;
  }
  const tc_pki_source_guard source_guard = {resolution->source, prepared->writes, CRL_SCOPE_WRITES};
  return tc_pki_source_guard_anchor((void*)&source_guard, resolution->anchor_index,
                                    workspace->tree->work, &prepared->anchor);
}

typedef struct {
  tc_x509_crl_prepared* prepared;
  tc_x509_crl_dependencies* dependencies;
  const tc_x509_crl_path_check* check;
} x509_crl_node_context;

/* The result for a certificate without evidence: END, or UNSUPPORTED when it has
 * a critical cRLDistributionPoints. That extension is then unprocessed, so no
 * policy may accept the certificate as merely uncovered. */
static TC_NOINLINE TC_TLV_result x509_crl_uncovered_result(const TC_X509_certificate* certificate,
                                                           const TC_TLV_limits* limits,
                                                           size_t* work)
{
  TC_X509_extension_summary extensions;
  const TC_TLV_result result = tc_x509_extensions_summarize(certificate, limits, work, &extensions);
  if (result != TC_TLV_OK)
    return result;
  return extensions.critical_distribution_points ? TC_TLV_UNSUPPORTED : TC_TLV_END;
}

/* Set exempt when certificate carries noRevAvail and the caller lets it skip
 * the revocation step (RFC 9608 section 4). exempt is zero on every failure,
 * so no parser status can pass for an exemption. A certificate that RFC 9608
 * section 2 or 3 forbids is INVALID. */
static TC_NOINLINE TC_TLV_result x509_no_rev_avail(const tc_x509_crl_prepared* prepared,
                                                   const TC_X509_certificate* certificate,
                                                   int* exempt)
{
  *exempt = 0;
  if (certificate->encoded.data && certificate->encoded.data == prepared->listed.data &&
      certificate->encoded.length == prepared->listed.length)
    return TC_TLV_OK;
  const tc_x509_crl_resolution* resolution = prepared->resolution;
  const TC_TLV_limits* limits = &resolution->options->parsing;
  size_t* work = prepared->workspace->tree->work;
  TC_bytes value;
  TC_TLV_result result =
      tc_pki_extension_find_id(certificate, TC_PKI_EXT_NO_REV_AVAIL, limits, work, &value);
  if (result != TC_TLV_OK || !value.data)
    return result;
  TC_X509_extension_summary extensions;
  result = tc_x509_extensions_summarize(certificate, limits, work, &extensions);
  if (result != TC_TLV_OK)
    return result;
  /* No exemption may rest on a certificate with an unhandled critical extension.
   * The summary counts a critical noRevAvail as one and also as misplaced, which
   * RFC 9608 section 2 forbids. */
  if (extensions.unknown_critical)
    return extensions.misplaced_critical ? TC_TLV_INVALID : TC_TLV_UNSUPPORTED;
  *exempt = !resolution->require_no_rev_avail_evidence;
  return TC_TLV_OK;
}

/* Evaluate one dependency node over every indexed scope. The prepared
 * resolution already validated and preflighted this operation. */
static TC_TLV_result x509_crl_node_evaluate(void* context, size_t index,
                                            TC_X509_crl_evidence* evidence, int* stop)
{
  const x509_crl_node_context* node = context;
  tc_x509_crl_prepared* prepared = node->prepared;
  const tc_x509_crl_resolution* resolution = prepared->resolution;
  const tc_x509_crl_resolution_workspace* workspace = prepared->workspace;
  TC_TLV_result result = TC_TLV_OK;
  const TC_X509_certificate* certificate = &workspace->views[TC_X509_CRL_MEMBER_VIEW];
  if (!tc_pki_equal(workspace->nodes[index].certificate, certificate->encoded)) {
    /* Nodes are evaluated one at a time, so the view holds through the scopes. */
    TC_X509_certificate* dependency = &workspace->views[TC_X509_CRL_DEPENDENCY_VIEW];
    certificate = dependency;
    result = tc_x509_crl_dependency_read(node->dependencies, index, dependency);
  }
  if (result != TC_TLV_OK) {
    *stop = 1;
    return result;
  }
  int exempt;
  result = x509_no_rev_avail(prepared, certificate, &exempt);
  if (result != TC_TLV_OK)
    return result;
  if (exempt) {
    /* As a signer or delegate it needs no status of its own. */
    *evidence = (TC_X509_crl_evidence){.reasons = TC_X509_CRL_ALL_REASONS};
    return TC_TLV_OK;
  }
  const tc_pki_distribution_point fallback = {0};
  const tc_x509_crl_query query = {certificate, &fallback, 0};
  node->dependencies->evaluating = index;
  prepared->pending = (TC_X509_crl_evidence){0};
  TC_TLV_result blocked = TC_TLV_OK;
  const tc_x509_crl_scope_processing processing = {.index = resolution->index,
                                                   .delta_policy = resolution->delta_policy,
                                                   .order_policy = resolution->order_policy,
                                                   .query = &query,
                                                   .states = workspace->states,
                                                   .capacity = workspace->state_capacity,
                                                   .evidence = &prepared->pending,
                                                   .check = node->check,
                                                   .scopes = workspace->scopes,
                                                   .signer_cache = workspace->signer_cache,
                                                   .authenticated_block = &blocked};
  result =
      tc_x509_crl_scope_run(&resolution->candidates->candidates, &processing,
                            &(tc_x509_crl_trust){.source = resolution->source,
                                                 .anchor_index = resolution->anchor_index,
                                                 .options = resolution->options,
                                                 .tree = workspace->tree,
                                                 .validation = workspace->validation,
                                                 .search = workspace->search,
                                                 .time = resolution->time},
                            &(tc_x509_crl_scope_selection){.from_certificate = 1, .all_scopes = 1},
                            prepared->writes, &prepared->source_failed, &prepared->scratch);
  *stop = prepared->source_failed;
  if (tc_pki_equal(certificate->encoded, prepared->target))
    prepared->blocked = blocked;
  if (result == TC_TLV_OK)
    *evidence = prepared->pending;
  if (result == TC_TLV_END && !*stop)
    result = x509_crl_uncovered_result(certificate, &resolution->options->parsing,
                                       workspace->tree->work);
  return result;
}

TC_TLV_result tc_x509_crl_resolve_target(tc_x509_crl_prepared* prepared, TC_bytes target,
                                         TC_X509_crl_evidence* out)
{
  const tc_x509_crl_resolution* resolution = prepared->resolution;
  tc_x509_crl_held_path* path = prepared->path;
  tc_x509_crl_dependencies dependencies = {.options = resolution->options,
                                           .anchor_index = resolution->anchor_index,
                                           .workspace = prepared->workspace,
                                           .anchor = &prepared->anchor,
                                           .writes = prepared->writes,
                                           .write_count = CRL_SCOPE_WRITES,
                                           .count = path ? path->dependency_count : 0,
                                           .evaluating = SIZE_MAX};
  const tc_x509_crl_path_check check = {&dependencies, tc_x509_crl_dependencies_check};
  x509_crl_node_context node = {prepared, &dependencies, &check};
  prepared->source_failed = 0;
  prepared->target = target;
  prepared->blocked = TC_TLV_OK;
  return tc_x509_crl_resolve_dependencies(target, &dependencies, x509_crl_node_evaluate, &node,
                                          path, out);
}

/* OCSP evidence for the members of one path check. The prepared CRL
 * resolution's write set, which also covers the search path, guards the anchor
 * and delegate candidates. */
struct tc_x509_crl_ocsp_members {
  const TC_X509_revocation_options* options;
  const TC_bytes* chain;
  /* Name and key of chain[described], kept while that member is viewed so the
   * next member's response needs no second parse of its issuer. described is
   * SIZE_MAX while empty. */
  TC_X509_trust_anchor next_issuer;
  size_t described;
};

typedef struct {
  tc_x509_crl_prepared* prepared;
  tc_x509_crl_ocsp_members* ocsp;
} x509_crl_path_context;

#if TC_X509_NEEDS_OCSP_VERIFY
/* Nonzero when the caller supplied an OCSP response for the member. */
static int x509_ocsp_supplied(const x509_crl_path_context* path, size_t index)
{
  return path->ocsp && index < path->ocsp->options->ocsp.count &&
         path->ocsp->options->ocsp.responses[index].length;
}

static void x509_ocsp_describe(tc_x509_crl_ocsp_members* ocsp, size_t index,
                               const TC_X509_certificate* certificate)
{
  ocsp->next_issuer.name = certificate->subject;
  ocsp->next_issuer.public_key = certificate->public_key;
  ocsp->described = index;
}

/* Describe chain[index] from the member view, when the next member has a
 * response. */
static void x509_ocsp_note_issuer(const x509_crl_path_context* path, size_t index)
{
  const TC_X509_certificate* view = &path->prepared->workspace->views[TC_X509_CRL_MEMBER_VIEW];
  if (x509_ocsp_supplied(path, index + 1) && view->encoded.data == path->ocsp->chain[index].data &&
      view->encoded.length == path->ocsp->chain[index].length)
    x509_ocsp_describe(path->ocsp, index, view);
}

/* The issuer of chain[index]: the selected anchor for the first member,
 * otherwise the previous member as described. A previous member without a
 * description is read here. Every span borrows stable input bytes. */
static TC_TLV_result x509_ocsp_issuer(const x509_crl_path_context* path, size_t index,
                                      const TC_X509_trust_anchor** issuer)
{
  tc_x509_crl_prepared* prepared = path->prepared;
  tc_x509_crl_ocsp_members* ocsp = path->ocsp;
  if (!index) {
    *issuer = &prepared->anchor.trust;
    return TC_TLV_OK;
  }
  if (ocsp->described != index - 1) {
    TC_X509_certificate* previous = &prepared->workspace->views[TC_X509_CRL_DEPENDENCY_VIEW];
    const TC_TLV_result result = tc_x509_crl_certificate_view(
        ocsp->chain[index - 1], &ocsp->options->signer_policy->parsing,
        prepared->workspace->validation, prepared->workspace->tree->work, previous);
    if (result != TC_TLV_OK)
      return result;
    x509_ocsp_describe(ocsp, index - 1, previous);
  }
  *issuer = &ocsp->next_issuer;
  return TC_TLV_OK;
}

/* Keep the delegate's three-state result. An unavailable delegate check may
 * not authorize GOOD, but it must not discard an authenticated REVOKED answer
 * about the target. */
static TC_TLV_result x509_ocsp_delegate_status(const x509_crl_path_context* path, TC_bytes delegate,
                                               TC_X509_crl_evidence* scratch,
                                               TC_X509_revocation_status* status)
{
  if (!scratch || !status)
    return TC_TLV_ARGUMENT;
  *scratch = (TC_X509_crl_evidence){0};
  *status = TC_X509_REVOCATION_UNDETERMINED;
  TC_TLV_result result = tc_x509_crl_resolve_target(path->prepared, delegate, scratch);
  if (result == TC_TLV_OK)
    result = tc_x509_crl_evidence_status(scratch, status);
  return result;
}

/* Authenticate the member's OCSP response. The delegate's own revocation is
 * checked by the caller, after this function's request is off the stack. */
static TC_NOINLINE TC_TLV_result x509_ocsp_member_verify(const x509_crl_path_context* path,
                                                         size_t index, TC_bytes certificate,
                                                         TC_X509_ocsp_report* verified)
{
  const TC_X509_revocation_options* options = path->ocsp->options;
  const TC_X509_path_workspace* validation = path->prepared->workspace->validation;
  size_t* work = path->prepared->workspace->tree->work;
  /* The validated path above a delegate holds the anchor and
   * chain[0..index-1], so delegates are validated under the anchor's path
   * controls (RFC 5937 section 3.1). The search path is free between scope runs
   * and holds the delegate path. */
  const tc_x509_crl_resolution_workspace* workspace = path->prepared->workspace;
  const tc_x509_ocsp_issuer_path above = {&path->prepared->anchor, path->ocsp->chain, index,
                                          workspace->search->path, workspace->search->capacity};
  const TC_X509_trust_anchor* issuer;
  const TC_TLV_result result = x509_ocsp_issuer(path, index, &issuer);
  if (result != TC_TLV_OK)
    return result;
  tc_pki_source_guard guard = {options->source, path->prepared->writes, CRL_SCOPE_WRITES};
  const TC_X509_store_source delegates = tc_pki_source_guard_bind(&guard);
  const TC_X509_ocsp_verify_request request = {options->ocsp.responses[index],
                                               certificate,
                                               {NULL, 0},
                                               issuer,
                                               &delegates,
                                               options->time,
                                               options->ocsp.max_responses,
                                               options->ocsp.max_certificates,
                                               &options->signer_policy->parsing,
                                               &options->signer_policy->signatures,
                                               options->signer_policy->flags &
                                                   TC_X509_PATH_EXCEPTIONS,
                                               TC_X509_OCSP_NONCE_REQUIRED};
  return tc_x509_ocsp_response_verify_path(&request, &above, validation, work, verified);
}

/* Verify the member's OCSP response and convert an accepted result to CRL
 * evidence with complete reason coverage. evidence also holds a delegate's CRL
 * evidence while it is checked, so it is meaningful only on OK. The caller falls
 * back to CRLs unless the result is LIMIT or ARGUMENT. REVOCATION_UNKNOWN
 * reports an authenticated "unknown". */
static TC_TLV_result x509_ocsp_member(const x509_crl_path_context* path, size_t index,
                                      TC_bytes certificate, TC_X509_crl_evidence* evidence)
{
  TC_X509_ocsp_report verified;
  TC_TLV_result result = x509_ocsp_member_verify(path, index, certificate, &verified);
  /* The response no longer needs this member's issuer, and the member view
   * holds the member. */
  x509_ocsp_note_issuer(path, index);
  if (result != TC_TLV_OK)
    return result;
  if (verified.responder_certificate.data && !verified.responder_nocheck) {
    TC_X509_revocation_status delegate = TC_X509_REVOCATION_UNDETERMINED;
    result = x509_ocsp_delegate_status(path, verified.responder_certificate, evidence, &delegate);
    if (result == TC_TLV_LIMIT || result == TC_TLV_ARGUMENT)
      return result;
    if (result == TC_TLV_OK && delegate == TC_X509_REVOCATION_REVOKED)
      return TC_TLV_UNSUPPORTED;
    /* REVOKED and UNKNOWN withhold acceptance, so they stand without the
     * delegate's status. GOOD needs it. */
    if (verified.status == TC_X509_REVOCATION_GOOD &&
        (result != TC_TLV_OK || delegate != TC_X509_REVOCATION_GOOD))
      return TC_TLV_UNSUPPORTED;
  }
  if (verified.status == TC_X509_REVOCATION_UNKNOWN)
    return TC_RESULT_REVOCATION_UNKNOWN;
  TC_X509_crl_evidence accepted = {0};
  accepted.reasons = TC_X509_CRL_ALL_REASONS;
  if (verified.status == TC_X509_REVOCATION_REVOKED) {
    accepted.revocation.found = 1;
    accepted.revocation.revoked_at = verified.revocation_time;
    accepted.revocation.reason =
        verified.has_reason ? verified.reason : TC_PKI_CRL_REASON_UNSPECIFIED;
  }
  *evidence = accepted;
  return TC_TLV_OK;
}
#endif

#if TC_X509_NEEDS_OCSP_VERIFY
/* Let the CRLs decide a member that OCSP reports unknown. Evidence that does
 * not settle it, including evidence through an uncovered signer, keeps
 * REVOCATION_UNKNOWN. Failures keep their own result. */
static TC_TLV_result x509_unknown_member(const x509_crl_path_context* path, TC_bytes encoded,
                                         TC_X509_crl_evidence* evidence)
{
  uint8_t* uncovered_used = path->prepared->workspace->uncovered_used;
  if (uncovered_used)
    *uncovered_used = 0;
  TC_TLV_result result = tc_x509_crl_resolve_target(path->prepared, encoded, evidence);
  if (result == TC_TLV_OK) {
    TC_X509_revocation_status status;
    result = tc_x509_crl_evidence_status(evidence, &status);
    if (result == TC_TLV_OK && status != TC_X509_REVOCATION_REVOKED &&
        (status != TC_X509_REVOCATION_GOOD || (uncovered_used && *uncovered_used)))
      return TC_RESULT_REVOCATION_UNKNOWN;
    return result;
  }
  return result == TC_TLV_END || result == TC_TLV_UNSUPPORTED ? TC_RESULT_REVOCATION_UNKNOWN
                                                              : result;
}
#endif

static TC_TLV_result x509_member_evidence(const x509_crl_path_context* path, size_t index,
                                          TC_bytes encoded, TC_X509_crl_evidence* evidence)
{
#if !TC_X509_NEEDS_OCSP_VERIFY
  /* The callback type passes index for OCSP response lookup. */
  (void)index;
#else
  /* Authenticated revocation is terminal. GOOD still consults CRLs so a
   * revocation from either source wins independent of evaluation order. */
  if (x509_ocsp_supplied(path, index)) {
    uint8_t* uncovered_used = path->prepared->workspace->uncovered_used;
    TC_X509_crl_evidence ocsp = {0};
    TC_TLV_result result = x509_ocsp_member(path, index, encoded, &ocsp);
    if (result == TC_TLV_LIMIT || result == TC_TLV_ARGUMENT)
      return result;
    if (result == TC_RESULT_REVOCATION_UNKNOWN)
      return x509_unknown_member(path, encoded, evidence);
    if (result == TC_TLV_OK) {
      if (ocsp.revocation.found) {
        *evidence = ocsp;
        return TC_TLV_OK;
      }
      const uint8_t ocsp_uncovered = uncovered_used ? *uncovered_used : 0;
      *evidence = (TC_X509_crl_evidence){0};
      result = tc_x509_crl_resolve_target(path->prepared, encoded, evidence);
      if (result == TC_TLV_LIMIT || result == TC_TLV_ARGUMENT)
        return result;
      if (result == TC_TLV_OK && evidence->revocation.found)
        return TC_TLV_OK;
      if (path->prepared->blocked != TC_TLV_OK)
        /* An authenticated CRL lists the member, conflicts or cannot be
         * ranked, so GOOD cannot stand. */
        return path->prepared->blocked;
      /* Only the evidence used for this decision contributes coverage gaps. */
      if (uncovered_used)
        *uncovered_used = ocsp_uncovered;
      *evidence = ocsp;
      return TC_TLV_OK;
    }
    if (uncovered_used)
      *uncovered_used = 0;
  }
#endif
  return tc_x509_crl_resolve_target(path->prepared, encoded, evidence);
}

/* Read one path member into the member view to decide whether noRevAvail
 * exempts it. The view stays for the dependency node of the same certificate. */
static TC_NOINLINE TC_TLV_result x509_member_exempt(const x509_crl_path_context* path,
                                                    TC_bytes encoded, int* exempt)
{
  tc_x509_crl_prepared* prepared = path->prepared;
  size_t* work = prepared->workspace->tree->work;
  TC_X509_certificate* member = &prepared->workspace->views[TC_X509_CRL_MEMBER_VIEW];
  prepared->listed = (TC_bytes){NULL, 0};
  TC_TLV_result result = tc_pki_storage_input(prepared->writes, CRL_SCOPE_WRITES, encoded, work);
  if (result == TC_TLV_OK)
    result = tc_x509_crl_certificate_view(encoded, &prepared->resolution->options->parsing,
                                          prepared->workspace->validation, work, member);
  if (result == TC_TLV_OK)
    result = x509_no_rev_avail(prepared, member, exempt);
  if (result == TC_TLV_OK && !*exempt)
    prepared->listed = encoded;
  return result;
}

/* An exempt member needs no evidence, so an unusable, GOOD or "unknown"
 * response leaves it exempt. An authenticated REVOKED answer still decides. */
static TC_TLV_result x509_exempt_member(const x509_crl_path_context* path, size_t index,
                                        TC_bytes encoded, TC_X509_crl_evidence* evidence,
                                        int* exempt)
{
#if TC_X509_NEEDS_OCSP_VERIFY
  if (x509_ocsp_supplied(path, index)) {
    TC_X509_crl_evidence found = {0};
    const TC_TLV_result result = x509_ocsp_member(path, index, encoded, &found);
    if (result == TC_TLV_LIMIT || result == TC_TLV_ARGUMENT)
      return result;
    if (result == TC_TLV_OK && found.revocation.found) {
      *evidence = found;
      return TC_TLV_OK;
    }
  }
#else
  (void)path;
  (void)index;
  (void)encoded;
  (void)evidence;
#endif
  *exempt = 1;
  return TC_TLV_OK;
}

/* Resolve one held path member. When uncovered members are reported, a
 * member whose evidence relied on a CRL signer without evidence counts as
 * uncovered too, unless that evidence shows it revoked. */
static TC_TLV_result x509_crl_path_certificate(void* context, size_t index, TC_bytes encoded,
                                               TC_X509_crl_evidence* evidence, int* exempt)
{
  const x509_crl_path_context* path = context;
  uint8_t* uncovered_used = path->prepared->workspace->uncovered_used;
  if (uncovered_used)
    *uncovered_used = 0;
  int unlisted = 0;
  TC_TLV_result result = x509_member_exempt(path, encoded, &unlisted);
  if (result != TC_TLV_OK)
    return result;
#if TC_X509_NEEDS_OCSP_VERIFY
  /* A member with a response takes its own issuer first and is described after
   * verification. */
  if (!x509_ocsp_supplied(path, index))
    x509_ocsp_note_issuer(path, index);
#endif
  if (unlisted)
    return x509_exempt_member(path, index, encoded, evidence, exempt);
  /* evidence is read only on OK, and for a revoked member. */
  result = x509_member_evidence(path, index, encoded, evidence);
  if (result == TC_TLV_OK && uncovered_used && *uncovered_used && !evidence->revocation.found)
    return TC_TLV_END;
  return result;
}

TC_TLV_result tc_x509_crl_path_operation(tc_x509_crl_held_path* held,
                                         const tc_x509_crl_resolution* resolution,
                                         const tc_x509_crl_resolution_workspace* workspace,
                                         tc_x509_crl_ocsp_members* ocsp)
{
  tc_x509_crl_prepared prepared;
  if (!held || !held->chain || !held->count || !held->out || !workspace || !workspace->views)
    return TC_TLV_ARGUMENT;
  TC_TLV_result result = tc_x509_crl_prepare(NULL, resolution, workspace, held, NULL, &prepared);
  if (result != TC_TLV_OK)
    return result;
  x509_crl_path_context context = {&prepared, ocsp};
  return tc_x509_crl_path_resolve(held->chain, held->count, x509_crl_path_certificate, &context,
                                  held->report_uncovered, held->out);
}

/* Check the OCSP responses and the chain against the validation workspace
 * that OCSP verification writes. The CRL operation checks the other
 * workspace arrays against these inputs. */
static TC_NOINLINE TC_TLV_result x509_ocsp_preflight(tc_x509_crl_ocsp_members* ocsp, size_t count,
                                                     const TC_X509_path_workspace* validation,
                                                     size_t* work)
{
  const TC_X509_revocation_ocsp* responses = &ocsp->options->ocsp;
  tc_pki_storage_plan plan;
  TC_bytes writes[TC_X509_PATH_STORAGE_COUNT];
  tc_pki_storage_plan_begin(&plan, writes, TC_X509_PATH_STORAGE_COUNT, *work);
  tc_x509_path_storage_plan(&plan, validation);
  tc_pki_storage_plan_seal(&plan);
  TC_PKI_PLAN_INPUT(&plan, ocsp->options, 1);
  TC_PKI_PLAN_INPUT(&plan, responses->responses, count);
  TC_PKI_PLAN_INPUT(&plan, ocsp->chain, count);
  tc_pki_storage_plan_input_spans(&plan, responses->responses, count);
  tc_pki_storage_plan_input_spans(&plan, ocsp->chain, count);
  return tc_pki_storage_plan_finish(&plan, work);
}

static TC_TLV_result x509_path_check_revocation(const TC_bytes* chain, size_t count,
                                                const TC_X509_revocation_options* options,
                                                const TC_X509_revocation_workspace* workspace,
                                                size_t* work, int report_uncovered,
                                                TC_X509_revocation_report* out)
{
  if (!options || !options->source || !options->signer_policy || !workspace ||
      !workspace->validation || !workspace->search || !workspace->scopes ||
      !workspace->signer_path || !workspace->signer_policies || !workspace->views || !work)
    return TC_TLV_ARGUMENT;
  /* CRL signer paths validate at signer_policy->at. Freshness and OCSP use
   * options->time.at. A single evaluation time keeps them consistent. */
  int time_order = 1;
  if (tc_x509_time_compare(&options->time.at, &options->signer_policy->at, &time_order) !=
          TC_TLV_OK ||
      time_order ||
      (options->ocsp.count &&
       (options->ocsp.count != count || !options->ocsp.responses || !options->ocsp.max_responses)))
    return TC_TLV_ARGUMENT;
  if (workspace->signer_path_capacity < workspace->search->capacity ||
      workspace->signer_policy_capacity < workspace->validation->policy_capacity)
    return TC_TLV_LIMIT;
  tc_x509_crl_ocsp_members ocsp = {.options = options, .chain = chain, .described = SIZE_MAX};
  if (options->ocsp.count) {
    if (!chain)
      return TC_TLV_ARGUMENT;
    TC_TLV_result result = x509_ocsp_preflight(&ocsp, count, workspace->validation, work);
    if (result != TC_TLV_OK)
      return result;
  }
  const tc_pki_tree_workspace tree = {workspace->validation->frames.data,
                                      workspace->validation->frames.capacity, work};
  tc_pki_store_candidates cursor = {.source = options->source,
                                    .limits = options->signer_policy->parsing,
                                    .remaining = options->source->candidate_count,
                                    .bytes_left = options->max_candidate_bytes};
  const TC_bytes candidate_metadata[] = {{(const uint8_t*)&cursor, sizeof cursor}};
  const tc_x509_crl_operation_source candidates = {
      {&cursor, options->source, tc_x509_crl_store_source_search},
      candidate_metadata,
      sizeof candidate_metadata / sizeof *candidate_metadata};
  const tc_x509_crl_resolution resolution = {.candidates = &candidates,
                                             .index = options->index,
                                             .source = options->source,
                                             .options = options->signer_policy,
                                             .anchor_index = options->anchor_index,
                                             .delta_policy = options->delta_policy,
                                             .order_policy = options->order_policy,
                                             .require_no_rev_avail_evidence =
                                                 options->require_no_rev_avail_evidence,
                                             .time = &options->time};
  tc_x509_crl_signer_cache signer_cache = {.path = workspace->signer_path,
                                           .path_capacity = workspace->signer_path_capacity,
                                           .policies = workspace->signer_policies,
                                           .policy_capacity = workspace->signer_policy_capacity};
  uint8_t uncovered_used = 0;
  const tc_x509_crl_resolution_workspace scratch = {.tree = &tree,
                                                    .validation = workspace->validation,
                                                    .search = workspace->search,
                                                    .states = workspace->states,
                                                    .state_capacity = workspace->state_capacity,
                                                    .nodes = workspace->nodes,
                                                    .node_capacity = workspace->node_capacity,
                                                    .indexed_dependencies = 1,
                                                    .scopes = workspace->scopes,
                                                    .scope_capacity = workspace->scope_capacity,
                                                    .signer_cache = &signer_cache,
                                                    .uncovered_used =
                                                        report_uncovered ? &uncovered_used : NULL,
                                                    .views = workspace->views};
  tc_x509_crl_held_path held = {0};
  held.chain = chain;
  held.count = count;
  held.out = out;
  held.metadata[CRL_PATH_OPTIONS] = (TC_bytes){(const uint8_t*)options, sizeof *options};
  held.metadata[CRL_PATH_WORKSPACE] = (TC_bytes){(const uint8_t*)workspace, sizeof *workspace};
  held.ocsp = options->ocsp.responses;
  held.ocsp_count = options->ocsp.count;
  held.report_uncovered = (uint8_t)report_uncovered;
  return tc_x509_crl_path_operation(&held, &resolution, &scratch,
                                    options->ocsp.count ? &ocsp : NULL);
}

TC_TLV_result TC_X509_path_check_revocation(const TC_bytes* chain, size_t count,
                                            const TC_X509_revocation_options* options,
                                            const TC_X509_revocation_workspace* workspace,
                                            size_t* work, TC_X509_revocation_report* out)
{
  return x509_path_check_revocation(chain, count, options, workspace, work, 0, out);
}

#if TC_ENABLE_X509_REVOCATION || TC_ENABLE_X509_REVOCATION_COVERAGE
TC_TLV_result tc_x509_path_revocation_coverage(const TC_bytes* chain, size_t count,
                                               const TC_X509_revocation_options* options,
                                               const TC_X509_revocation_workspace* workspace,
                                               size_t* work, TC_X509_revocation_report* out)
{
  return x509_path_check_revocation(chain, count, options, workspace, work, 1, out);
}
#endif

TC_X509_path_status tc_x509_crl_dependencies_path(const TC_X509_search_report* path,
                                                  const tc_x509_crl_resolution_workspace* workspace,
                                                  size_t* count, const TC_bytes* writes,
                                                  size_t write_count, size_t evaluating,
                                                  size_t* work)
{
  if (!path || !workspace || !count || !work || (path->count && !path->path) ||
      (write_count && !writes) || *count > workspace->node_capacity ||
      (workspace->node_capacity && !workspace->nodes))
    return TC_X509_PATH_ERROR;
  int unresolved = 0;
  for (size_t i = 0; i < path->count; ++i) {
    size_t index;
    tc_x509_crl_dependencies dep = {
        .workspace = workspace, .count = *count, .writes = writes, .write_count = write_count};
    TC_TLV_result result = tc_x509_crl_dependency_add(&dep, path->path[i], work, &index);
    *count = dep.count;
    if (result != TC_TLV_OK)
      return tc_x509_path_status(result);
    switch ((int)workspace->nodes[index].status) {
    case TC_X509_REVOCATION_REVOKED:
      return TC_X509_PATH_INVALID;
    case TC_X509_REVOCATION_UNDETERMINED:
      /* The scope already verified the CRL and looked up the current
       * certificate. When that certificate is the signer, the lookup can
       * establish its status without recursing into the same leaf. */
      if (index != evaluating || i + 1 != path->count)
        unresolved = 1;
      break;
    case TC_X509_REVOCATION_GOOD:
      break;
    case TC_X509_CRL_NODE_GOOD_UNCOVERED:
    case TC_X509_CRL_NODE_UNCOVERED:
      /* Accepted only when the caller reports uncovered members. */
      if (workspace->uncovered_used)
        *workspace->uncovered_used = 1;
      else
        unresolved = 1;
      break;
    default:
      return TC_X509_PATH_ERROR;
    }
  }
  return unresolved ? TC_X509_PATH_UNSUPPORTED : TC_X509_PATH_VALID;
}

TC_X509_signature_result tc_x509_crl_selected_anchor_check(
    const tc_x509_crl_selected* selected, const TC_X509_store_anchor* anchor,
    const TC_X509_signature_provider* provider, const TC_TLV_limits* limits,
    const TC_X509_name_workspace* names, size_t* work)
{
  if (!selected || !selected->base || !anchor || !provider || !limits || !names || !work)
    return TC_X509_SIGNATURE_ERROR;
  const TC_TLV_result usage = tc_x509_crl_anchor_usage(anchor);
  if (usage != TC_TLV_OK)
    return tc_pki_signature_error(usage);
  const TC_X509_crl* records[] = {selected->base, selected->delta};
  for (size_t i = 0; i < sizeof records / sizeof *records; ++i) {
    if (!records[i])
      continue;
    TC_X509_signature_result result =
        tc_x509_crl_anchor_check(records[i], &anchor->trust, provider, limits, names, work);
    if (result != TC_X509_SIGNATURE_VALID)
      return result;
  }
  return TC_X509_SIGNATURE_VALID;
}

TC_TLV_result tc_x509_crl_dependency_find(TC_X509_revocation_node* nodes, size_t capacity,
                                          size_t* count, TC_bytes certificate, size_t* work,
                                          size_t* index)
{
  if (!count || !work || !index || *count > capacity || (capacity && !nodes) || !certificate.data ||
      !certificate.length)
    return TC_TLV_ARGUMENT;
  for (size_t i = 0; i < *count; ++i) {
    const TC_bytes previous = nodes[i].certificate;
    TC_TLV_result result = tc_pki_work_charge(work, 1);
    if (result != TC_TLV_OK)
      return result;
    if (previous.length != certificate.length)
      continue;
    result = tc_pki_work_charge(work, certificate.length);
    if (result != TC_TLV_OK)
      return result;
    if (tc_pki_equal(previous, certificate)) {
      *index = i;
      return TC_TLV_OK;
    }
  }
  if (*count == capacity)
    return TC_TLV_LIMIT;
  nodes[*count] = (TC_X509_revocation_node){.certificate = certificate,
                                            .status = TC_X509_REVOCATION_UNDETERMINED};
  *index = (*count)++;
  return TC_TLV_OK;
}

TC_TLV_result tc_x509_crl_dependency_find_indexed(TC_X509_revocation_node* nodes, size_t capacity,
                                                  size_t* count, TC_bytes certificate, size_t* work,
                                                  size_t* index)
{
  size_t cursor, bucket;
  if (!nodes || !count || !work || !index || *count > capacity || !certificate.data ||
      !certificate.length)
    return TC_TLV_ARGUMENT;
  if (!capacity)
    return TC_TLV_LIMIT;
  if (!*count) {
    if (tc_pki_work_charge(work, capacity) != TC_TLV_OK)
      return TC_TLV_LIMIT;
    for (size_t i = 0; i < capacity; ++i)
      nodes[i].hash_head = SIZE_MAX;
  }
  if (tc_pki_work_charge(work, certificate.length) != TC_TLV_OK)
    return TC_TLV_LIMIT;
  bucket = (size_t)tc_x509_crl_bytes_hash(certificate) % capacity;
  for (cursor = nodes[bucket].hash_head; cursor != SIZE_MAX; cursor = nodes[cursor].hash_next) {
    if (cursor >= *count)
      return TC_TLV_ARGUMENT;
    const TC_bytes previous = nodes[cursor].certificate;
    if (tc_pki_work_charge(work, 1) != TC_TLV_OK)
      return TC_TLV_LIMIT;
    if (previous.length != certificate.length)
      continue;
    if (tc_pki_work_charge(work, certificate.length) != TC_TLV_OK)
      return TC_TLV_LIMIT;
    if (tc_pki_equal(previous, certificate)) {
      *index = cursor;
      return TC_TLV_OK;
    }
  }
  if (*count == capacity)
    return TC_TLV_LIMIT;
  nodes[*count].certificate = certificate;
  nodes[*count].status = TC_X509_REVOCATION_UNDETERMINED;
  nodes[*count].hash_next = nodes[bucket].hash_head;
  nodes[bucket].hash_head = *count;
  *index = (*count)++;
  return TC_TLV_OK;
}
#endif
