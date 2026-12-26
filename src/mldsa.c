/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* ML-DSA verification (FIPS 204). Contract: mldsa_internal.h.
 *
 * Verification reads only the public key, message, context and signature, all
 * public, so branches and table indices may depend on any value here.
 *
 * To keep RAM small, each row of w' = A*z - c*t1*2^d is computed on its own.
 * A is sampled coefficient by coefficient from its XOF and never stored, and
 * z[j] is decoded and transformed again for every row. Three polynomials
 * serve all parameter sets. */
#include "mldsa_internal.h"

#if TC_ENABLE_ML_DSA
#include "internal.h"
#include "progmem_internal.h"

/* FIPS 204 section 4, Table 1. */
#define TC_MLDSA_Q UINT32_C(8380417)
#define TC_MLDSA_D 13u
/* -q^-1 mod 2^32 for Montgomery reduction with R = 2^32. */
#define TC_MLDSA_QINV UINT32_C(4236238847)
/* 256^-1 * R^2 mod q. Scales an inverse NTT and removes the R^-1 left by one
 * Montgomery product. */
#define TC_MLDSA_INVERSE_SCALE UINT32_C(41978)
#define TC_MLDSA_SEED_BYTES 32u
/* Lengths of tr and mu (Algorithm 8). */
#define TC_MLDSA_HASH_BYTES 64u
/* Packed bytes of one t1 polynomial (Algorithm 22). */
#define TC_MLDSA_T1_BYTES 320u
#define TC_MLDSA_T1_BITS 10u

/* zetas[k] = 1753^BitRev8(k) * 2^32 mod q, the zetas of FIPS 204 Algorithms
 * 41 and 42 in Montgomery form. */
static const uint32_t tc_mldsa_zetas[TC_MLDSA_N] TC_FLASH_STORAGE = {
    4193792, 25847,   5771523, 7861508, 237124,  7602457, 7504169, 466468,  1826347, 2353451,
    8021166, 6288512, 3119733, 5495562, 3111497, 2680103, 2725464, 1024112, 7300517, 3585928,
    7830929, 7260833, 2619752, 6271868, 6262231, 4520680, 6980856, 5102745, 1757237, 8360995,
    4010497, 280005,  2706023, 95776,   3077325, 3530437, 6718724, 4788269, 5842901, 3915439,
    4519302, 5336701, 3574422, 5512770, 3539968, 8079950, 2348700, 7841118, 6681150, 6736599,
    3505694, 4558682, 3507263, 6239768, 6779997, 3699596, 811944,  531354,  954230,  3881043,
    3900724, 5823537, 2071892, 5582638, 4450022, 6851714, 4702672, 5339162, 6927966, 3475950,
    2176455, 6795196, 7122806, 1939314, 4296819, 7380215, 5190273, 5223087, 4747489, 126922,
    3412210, 7396998, 2147896, 2715295, 5412772, 4686924, 7969390, 5903370, 7709315, 7151892,
    8357436, 7072248, 7998430, 1349076, 1852771, 6949987, 5037034, 264944,  508951,  3097992,
    44288,   7280319, 904516,  3958618, 4656075, 8371839, 1653064, 5130689, 2389356, 8169440,
    759969,  7063561, 189548,  4827145, 3159746, 6529015, 5971092, 8202977, 1315589, 1341330,
    1285669, 6795489, 7567685, 6940675, 5361315, 4499357, 4751448, 3839961, 2091667, 3407706,
    2316500, 3817976, 5037939, 2244091, 5933984, 4817955, 266997,  2434439, 7144689, 3513181,
    4860065, 4621053, 7183191, 5187039, 900702,  1859098, 909542,  819034,  495491,  6767243,
    8337157, 7857917, 7725090, 5257975, 2031748, 3207046, 4823422, 7855319, 7611795, 4784579,
    342297,  286988,  5942594, 4108315, 3437287, 5038140, 1735879, 203044,  2842341, 2691481,
    5790267, 1265009, 4055324, 1247620, 2486353, 1595974, 4613401, 1250494, 2635921, 4832145,
    5386378, 1869119, 1903435, 7329447, 7047359, 1237275, 5062207, 6950192, 7929317, 1312455,
    3306115, 6417775, 7100756, 1917081, 5834105, 7005614, 1500165, 777191,  2235880, 3406031,
    7838005, 5548557, 6709241, 6533464, 5796124, 4656147, 594136,  4603424, 6366809, 2432395,
    2454455, 8215696, 1957272, 3369112, 185531,  7173032, 5196991, 162844,  1616392, 3014001,
    810149,  1652634, 4686184, 6581310, 5341501, 3523897, 3866901, 269760,  2213111, 7404533,
    1717735, 472078,  7953734, 1723600, 6577327, 1910376, 6712985, 7276084, 8119771, 4546524,
    5441381, 6144432, 7959518, 6094090, 183443,  7403526, 1612842, 4834730, 7826001, 3919660,
    8332111, 7018208, 3937738, 1400424, 7534263, 1976782};

/* One row of FIPS 204 section 4, Table 1. */
typedef struct {
  uint8_t k, l, tau, omega, beta;
  uint8_t commitment_bytes; /* lambda / 4, the length of c~ */
  uint8_t gamma1_log2;      /* gamma1 = 2^gamma1_log2 */
  uint8_t w1_bits;          /* bits of one w1 coefficient */
  uint32_t gamma2;
} tc_mldsa_parameters;

/* Fill p for an enabled parameter set. Returns 0 for any other value. */
static int tc_mldsa_select(unsigned parameter_set, tc_mldsa_parameters* p)
{
  switch (parameter_set) {
#if TC_MLDSA_ENABLE_44
  case 44:
    *p = (tc_mldsa_parameters){4, 4, 39, 80, 78, 32, 17, 6, (TC_MLDSA_Q - 1) / 88};
    return 1;
#endif
#if TC_MLDSA_ENABLE_65
  case 65:
    *p = (tc_mldsa_parameters){6, 5, 49, 55, 196, 48, 19, 4, (TC_MLDSA_Q - 1) / 32};
    return 1;
#endif
#if TC_MLDSA_ENABLE_87
  case 87:
    *p = (tc_mldsa_parameters){8, 7, 60, 75, 120, 64, 19, 4, (TC_MLDSA_Q - 1) / 32};
    return 1;
#endif
  default:
    (void)p;
    return 0;
  }
}

/* Addition, subtraction and Montgomery multiplication of residues in [0, q). */
static uint32_t tc_mldsa_add(uint32_t a, uint32_t b)
{
  const uint32_t sum = a + b;
  return sum >= TC_MLDSA_Q ? sum - TC_MLDSA_Q : sum;
}

static uint32_t tc_mldsa_sub(uint32_t a, uint32_t b)
{
  return tc_mldsa_add(a, TC_MLDSA_Q - b);
}

/* a * b * 2^-32 mod q (Algorithm 49). a * b < q * 2^32 keeps the result of
 * the reduction below 2q. */
static uint32_t tc_mldsa_multiply(uint32_t a, uint32_t b)
{
  const uint64_t product = (uint64_t)a * b;
  const uint32_t m = (uint32_t)product * TC_MLDSA_QINV;
  const uint32_t reduced = (uint32_t)((product + (uint64_t)m * TC_MLDSA_Q) >> 32);
  return reduced >= TC_MLDSA_Q ? reduced - TC_MLDSA_Q : reduced;
}

/* NTT in place (Algorithm 41). */
static void tc_mldsa_ntt(uint32_t* w)
{
  unsigned m = 0, length, start, j;
  for (length = 128; length >= 1; length >>= 1) {
    for (start = 0; start < TC_MLDSA_N; start += 2 * length) {
      const uint32_t zeta = TC_FLASH_DWORD(tc_mldsa_zetas + ++m);
      for (j = start; j < start + length; ++j) {
        const uint32_t t = tc_mldsa_multiply(zeta, w[j + length]);
        w[j + length] = tc_mldsa_sub(w[j], t);
        w[j] = tc_mldsa_add(w[j], t);
      }
    }
  }
}

/* Inverse NTT in place (Algorithm 42) of a sum of Montgomery products. The
 * final scaling removes their 2^-32 factor. */
static void tc_mldsa_inverse_ntt(uint32_t* w)
{
  unsigned m = TC_MLDSA_N, length, start, j;
  for (length = 1; length < TC_MLDSA_N; length <<= 1) {
    for (start = 0; start < TC_MLDSA_N; start += 2 * length) {
      const uint32_t zeta = TC_MLDSA_Q - TC_FLASH_DWORD(tc_mldsa_zetas + --m);
      for (j = start; j < start + length; ++j) {
        const uint32_t t = w[j];
        w[j] = tc_mldsa_add(t, w[j + length]);
        w[j + length] = tc_mldsa_multiply(zeta, tc_mldsa_sub(t, w[j + length]));
      }
    }
  }
  for (j = 0; j < TC_MLDSA_N; ++j)
    w[j] = tc_mldsa_multiply(w[j], TC_MLDSA_INVERSE_SCALE);
}

/* Read 256 little-endian fields of bits bits each, at most 20, from 32 * bits
 * bytes (Algorithm 18). */
static void tc_mldsa_unpack(uint32_t* out, const uint8_t* in, unsigned bits)
{
  const uint32_t mask = (UINT32_C(1) << bits) - 1;
  uint32_t pending = 0;
  unsigned held = 0, i;
  for (i = 0; i < TC_MLDSA_N; ++i) {
    while (held < bits) {
      pending |= (uint32_t)*in++ << held;
      held += 8;
    }
    out[i] = pending & mask;
    pending >>= bits;
    held -= bits;
  }
}

/* Decode one polynomial of z as residues mod q (BitUnpack, Algorithm 19, as
 * sigDecode uses it in Algorithm 27). Returns 0 when its infinity norm
 * reaches gamma1 - beta (the z check of Algorithm 8). */
static int tc_mldsa_z(uint32_t* out, const uint8_t* in, const tc_mldsa_parameters* p)
{
  const uint32_t gamma1 = UINT32_C(1) << p->gamma1_log2;
  const uint32_t limit = gamma1 - p->beta;
  int in_range = 1;
  unsigned i;
  tc_mldsa_unpack(out, in, p->gamma1_log2 + 1u);
  for (i = 0; i < TC_MLDSA_N; ++i) {
    const uint32_t field = out[i]; /* gamma1 - coefficient */
    const uint32_t magnitude = field > gamma1 ? field - gamma1 : gamma1 - field;
    if (magnitude >= limit)
      in_range = 0;
    out[i] = field > gamma1 ? TC_MLDSA_Q - magnitude : magnitude;
  }
  return in_range;
}

/* The strictness checks of HintBitUnpack (Algorithm 21). hint holds omega
 * positions and then k running totals. Totals may not decrease or pass
 * omega, positions increase within a polynomial and unused positions are
 * zero. */
static int tc_mldsa_hint_valid(const uint8_t* hint, const tc_mldsa_parameters* p)
{
  unsigned index = 0, i;
  for (i = 0; i < p->k; ++i) {
    const unsigned end = hint[p->omega + i];
    unsigned first = index;
    if (end < index || end > p->omega)
      return 0;
    for (; index < end; ++index)
      if (index > first && hint[index - 1] >= hint[index])
        return 0;
  }
  for (; index < p->omega; ++index)
    if (hint[index] != 0)
      return 0;
  return 1;
}

/* c = SampleInBall(c~) (Algorithm 29), then its NTT. */
static void tc_mldsa_challenge(TC_MLDSA_workspace* workspace, const uint8_t* seed,
                               const tc_mldsa_parameters* p)
{
  uint32_t* c = workspace->challenge;
  uint8_t signs[8], j;
  unsigned i, bit;
  tc_keccak_init(&workspace->expand, TC_KECCAK_SHAKE256_RATE);
  tc_keccak_absorb(&workspace->expand, seed, p->commitment_bytes);
  tc_keccak_finish(&workspace->expand, TC_KECCAK_DOMAIN_SHAKE);
  tc_keccak_squeeze(&workspace->expand, signs, sizeof signs);
  memset(c, 0, sizeof workspace->challenge);
  for (i = TC_MLDSA_N - p->tau, bit = 0; i < TC_MLDSA_N; ++i, ++bit) {
    do
      tc_keccak_squeeze(&workspace->expand, &j, 1);
    while (j > i);
    c[i] = c[j];
    c[j] = (signs[bit / 8] >> (bit % 8)) & 1u ? TC_MLDSA_Q - 1 : 1;
  }
  tc_mldsa_ntt(c);
}

/* sum += A[row][column] * factor in the NTT domain. The entry of A is
 * RejNTTPoly(rho || column || row) (Algorithms 30 and 32), with
 * CoeffFromThreeBytes (Algorithm 14). */
static void tc_mldsa_add_matrix_product(TC_MLDSA_workspace* workspace, const uint8_t* rho,
                                        unsigned row, unsigned column)
{
  const uint8_t indices[2] = {(uint8_t)column, (uint8_t)row};
  uint8_t bytes[3];
  unsigned i = 0;
  tc_keccak_init(&workspace->expand, TC_KECCAK_SHAKE128_RATE);
  tc_keccak_absorb(&workspace->expand, rho, TC_MLDSA_SEED_BYTES);
  tc_keccak_absorb(&workspace->expand, indices, sizeof indices);
  tc_keccak_finish(&workspace->expand, TC_KECCAK_DOMAIN_SHAKE);
  while (i < TC_MLDSA_N) {
    uint32_t a;
    tc_keccak_squeeze(&workspace->expand, bytes, sizeof bytes);
    a = (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 | (uint32_t)(bytes[2] & 0x7fu) << 16;
    if (a < TC_MLDSA_Q) {
      workspace->sum[i] =
          tc_mldsa_add(workspace->sum[i], tc_mldsa_multiply(a, workspace->factor[i]));
      ++i;
    }
  }
}

/* UseHint (Algorithm 40) over Decompose (Algorithm 36) for r in [0, q). */
static uint32_t tc_mldsa_use_hint(uint32_t r, int hint, uint32_t gamma2)
{
  const uint32_t alpha = 2 * gamma2;
  const uint32_t m = (TC_MLDSA_Q - 1) / alpha;
  const uint32_t low = r % alpha;
  uint32_t high = r / alpha;
  int positive = low != 0 && low <= gamma2; /* r0 > 0 */
  if (low > gamma2)
    ++high;
  if (high == m) { /* r - r0 = q - 1 */
    high = 0;
    positive = 0;
  }
  if (!hint)
    return high;
  if (positive)
    return high + 1 == m ? 0 : high + 1;
  return high == 0 ? m - 1 : high - 1;
}

/* Apply the hints of one row to w' and absorb w1Encode of the result
 * (Algorithm 28). hint[first..end) are the row's increasing positions. */
static void tc_mldsa_absorb_w1(TC_MLDSA_workspace* workspace, const uint8_t* hint, unsigned first,
                               unsigned end, const tc_mldsa_parameters* p)
{
  uint8_t chunk[32];
  uint32_t pending = 0;
  unsigned held = 0, used = 0, i;
  for (i = 0; i < TC_MLDSA_N; ++i) {
    const int hinted = first < end && hint[first] == i;
    if (hinted)
      ++first;
    pending |= tc_mldsa_use_hint(workspace->sum[i], hinted, p->gamma2) << held;
    held += p->w1_bits;
    while (held >= 8) {
      chunk[used++] = (uint8_t)pending;
      pending >>= 8;
      held -= 8;
    }
    if (used == sizeof chunk) {
      tc_keccak_absorb(&workspace->commitment, chunk, used);
      used = 0;
    }
  }
  /* 256 coefficients of 4 or 6 bits end on a byte boundary. */
  tc_keccak_absorb(&workspace->commitment, chunk, used);
}

/* tr = H(pk, 64) and mu = H(tr || M', 64), where M' = 0 || |ctx| || ctx || M
 * (Algorithm 3 step 5 and Algorithm 8). Starts the commitment hash with mu. */
static void tc_mldsa_message(TC_MLDSA_workspace* workspace, TC_bytes public_key,
                             const TC_bytes* message, size_t message_parts, TC_bytes context)
{
  const uint8_t prefix[2] = {0, (uint8_t)context.length};
  uint8_t digest[TC_MLDSA_HASH_BYTES];
  size_t i;
  tc_keccak_init(&workspace->expand, TC_KECCAK_SHAKE256_RATE);
  tc_keccak_absorb(&workspace->expand, public_key.data, public_key.length);
  tc_keccak_finish(&workspace->expand, TC_KECCAK_DOMAIN_SHAKE);
  tc_keccak_squeeze(&workspace->expand, digest, sizeof digest);
  tc_keccak_init(&workspace->expand, TC_KECCAK_SHAKE256_RATE);
  tc_keccak_absorb(&workspace->expand, digest, sizeof digest);
  tc_keccak_absorb(&workspace->expand, prefix, sizeof prefix);
  tc_keccak_absorb(&workspace->expand, context.data, context.length);
  for (i = 0; i < message_parts; ++i)
    tc_keccak_absorb(&workspace->expand, message[i].data, message[i].length);
  tc_keccak_finish(&workspace->expand, TC_KECCAK_DOMAIN_SHAKE);
  tc_keccak_squeeze(&workspace->expand, digest, sizeof digest);
  tc_keccak_init(&workspace->commitment, TC_KECCAK_SHAKE256_RATE);
  tc_keccak_absorb(&workspace->commitment, digest, sizeof digest);
}

/* ML-DSA.Verify_internal (Algorithm 8) on inputs of checked lengths. */
static TC_result tc_mldsa_check(const tc_mldsa_parameters* p, TC_bytes public_key,
                                const TC_bytes* message, size_t message_parts, TC_bytes context,
                                const uint8_t* signature, TC_MLDSA_workspace* workspace)
{
  const uint8_t* rho = public_key.data;
  const uint8_t* t1 = rho + TC_MLDSA_SEED_BYTES;
  const size_t z_bytes = 32u * (p->gamma1_log2 + 1u);
  const uint8_t* z = signature + p->commitment_bytes;
  const uint8_t* hint = z + p->l * z_bytes;
  uint8_t expected[TC_MLDSA_HASH_BYTES];
  unsigned i, j, n, first = 0;

  if (!tc_mldsa_hint_valid(hint, p))
    return TC_RESULT_INVALID;
  for (j = 0; j < p->l; ++j)
    if (!tc_mldsa_z(workspace->factor, z + j * z_bytes, p))
      return TC_RESULT_INVALID;

  tc_mldsa_message(workspace, public_key, message, message_parts, context);
  tc_mldsa_challenge(workspace, signature, p);

  /* w1' = UseHint(h, w') of Algorithm 8, one row at a time. */
  for (i = 0; i < p->k; ++i) {
    const unsigned end = hint[p->omega + i];
    memset(workspace->sum, 0, sizeof workspace->sum);
    for (j = 0; j < p->l; ++j) {
      (void)tc_mldsa_z(workspace->factor, z + j * z_bytes, p);
      tc_mldsa_ntt(workspace->factor);
      tc_mldsa_add_matrix_product(workspace, rho, i, j);
    }
    tc_mldsa_unpack(workspace->factor, t1 + (size_t)i * TC_MLDSA_T1_BYTES, TC_MLDSA_T1_BITS);
    for (n = 0; n < TC_MLDSA_N; ++n)
      workspace->factor[n] <<= TC_MLDSA_D; /* at most q - 1 */
    tc_mldsa_ntt(workspace->factor);
    for (n = 0; n < TC_MLDSA_N; ++n)
      workspace->sum[n] = tc_mldsa_sub(
          workspace->sum[n], tc_mldsa_multiply(workspace->challenge[n], workspace->factor[n]));
    tc_mldsa_inverse_ntt(workspace->sum);
    tc_mldsa_absorb_w1(workspace, hint, first, end, p);
    first = end;
  }

  /* c~' = H(mu || w1Encode(w1')) of Algorithm 8. Both values are public, so an ordinary
   * comparison serves. */
  tc_keccak_finish(&workspace->commitment, TC_KECCAK_DOMAIN_SHAKE);
  tc_keccak_squeeze(&workspace->commitment, expected, p->commitment_bytes);
  return memcmp(expected, signature, p->commitment_bytes) == 0 ? TC_RESULT_OK : TC_RESULT_INVALID;
}

uint32_t tc_mldsa_verify_work(unsigned parameter_set)
{
  tc_mldsa_parameters p;
  return tc_mldsa_select(parameter_set, &p) ? TC_MLDSA_VERIFY_WORK((uint32_t)p.k, p.l) : 0;
}

/* The written object is valid and disjoint from every input. */
static int tc_mldsa_disjoint(const void* output, size_t length, TC_bytes public_key,
                             const TC_bytes* message, size_t message_parts, TC_bytes context,
                             TC_bytes signature)
{
  return tc_internal_ranges_disjoint(output, length, public_key.data, public_key.length) &&
         tc_internal_ranges_disjoint(output, length, context.data, context.length) &&
         tc_internal_ranges_disjoint(output, length, signature.data, signature.length) &&
         tc_internal_parts_valid(message, message_parts, output, length);
}

TC_result tc_mldsa_verify(unsigned parameter_set, TC_bytes public_key, const TC_bytes* message,
                          size_t message_parts, TC_bytes context, TC_bytes signature,
                          TC_MLDSA_workspace* workspace, TC_work_budget* work)
{
  tc_mldsa_parameters p;
  if (!workspace || !work || !tc_internal_span_valid(public_key.data, public_key.length) ||
      !tc_internal_span_valid(context.data, context.length) ||
      !tc_internal_span_valid(signature.data, signature.length) ||
      context.length > TC_MLDSA_MAX_CONTEXT_BYTES ||
      !tc_internal_ranges_disjoint(workspace, sizeof *workspace, work, sizeof *work) ||
      !tc_mldsa_disjoint(workspace, sizeof *workspace, public_key, message, message_parts, context,
                         signature) ||
      !tc_mldsa_disjoint(work, sizeof *work, public_key, message, message_parts, context,
                         signature))
    return TC_RESULT_ARGUMENT;
  if (!tc_mldsa_select(parameter_set, &p))
    return TC_RESULT_UNSUPPORTED;
  /* pkDecode and sigDecode lengths (FIPS 204 section 3.6.2). */
  if (public_key.length != TC_MLDSA_SEED_BYTES + (size_t)p.k * TC_MLDSA_T1_BYTES ||
      signature.length !=
          p.commitment_bytes + (size_t)p.l * 32u * (p.gamma1_log2 + 1u) + p.omega + p.k)
    return TC_RESULT_INVALID;
  const uint32_t cost = TC_MLDSA_VERIFY_WORK((uint32_t)p.k, p.l);
  if (work->remaining < cost)
    return TC_RESULT_LIMIT;
  work->remaining -= cost;
  return tc_mldsa_check(&p, public_key, message, message_parts, context, signature.data, workspace);
}
#endif
