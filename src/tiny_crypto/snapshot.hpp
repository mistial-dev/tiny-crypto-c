/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* The slot, reader and store shapes shared by the certificate store and the
 * TWIC canceled card list wrappers. Slot states follow snapshot.h.
 * Conventions: docs/cpp.md. Library-wide contracts: docs/api.md. */
#ifndef TINY_CRYPTO_SNAPSHOT_HPP_
#define TINY_CRYPTO_SNAPSHOT_HPP_

#ifndef __cplusplus
#error Do not include snapshot.hpp in a C project, include snapshot.h instead
#endif

#include <tiny_crypto/common.hpp>
#include <tiny_crypto/snapshot.h>

namespace tiny_crypto {
namespace detail {

/* Protocol names the C Store and Snapshot types and binds their discard,
 * publish, acquire and release entry points. */

/** One caller-placed snapshot slot. */
template <class Protocol> class SnapshotSlot {
  template <class> friend class SnapshotStore;

protected:
  typename Protocol::Snapshot slot_{};

  SnapshotSlot() noexcept = default;
  ~SnapshotSlot() noexcept = default;
  SnapshotSlot(const SnapshotSlot&) = delete;
  SnapshotSlot& operator=(const SnapshotSlot&) = delete;

public:
  /** Return a PREPARED slot without readers to FREE and clear its payload. Returns OK, or
   * ARGUMENT for any other slot state, with the slot unchanged. The caller owns the storage
   * the payload borrowed. */
  TC_CPP_NODISCARD result discard() noexcept
  {
    return Protocol::discard(&slot_);
  }
  /** Read the slot's publication state before preparing or retiring its contents. */
  TC_CPP_NODISCARD ::TC_snapshot_state state() const noexcept
  {
    return slot_.state;
  }
};

/** One reference to a published snapshot, released at scope exit. */
template <class Protocol> class SnapshotReader {
  template <class> friend class SnapshotStore;

protected:
  typename Protocol::Snapshot* held_ = nullptr;

  SnapshotReader() noexcept = default;
  ~SnapshotReader() noexcept
  {
    if (held_)
      Protocol::release(held_);
  }
  SnapshotReader(const SnapshotReader&) = delete;
  SnapshotReader& operator=(const SnapshotReader&) = delete;

public:
  /** Release one acquired reference. The last reader of a RETIRED slot returns it to FREE and
   * clears its payload, so the caller can reclaim the borrowed storage. */
  TC_CPP_NODISCARD result release() noexcept
  {
    if (!held_)
      return TC_RESULT_ARGUMENT;
    const result rc = Protocol::release(held_);
    if (rc == TC_OK)
      held_ = nullptr;
    return rc;
  }
};

/** Publish prepared snapshots and retain earlier revisions while readers hold them. */
template <class Protocol> class SnapshotStore {
  typename Protocol::Store store_{};

public:
  SnapshotStore() noexcept = default;
  SnapshotStore(const SnapshotStore&) = delete;
  SnapshotStore& operator=(const SnapshotStore&) = delete;

  /** Return the current publication revision for detecting concurrent updates. */
  TC_CPP_NODISCARD size_t revision() const noexcept
  {
    return store_.revision;
  }
  /** Make slot CURRENT. Authorize and persist changes, with any rollback floor, before
   * publication. expected_revision must equal the current revision, which then increments. */
  TC_CPP_NODISCARD result publish(size_t expected_revision, SnapshotSlot<Protocol>& slot) noexcept
  {
    return Protocol::publish(&store_, expected_revision, &slot.slot_);
  }
  /** Add reader to the current snapshot. Each successful acquire needs one release, after all
   * borrowed results expire. A reader that already holds a snapshot returns ARGUMENT. */
  TC_CPP_NODISCARD result acquire(SnapshotReader<Protocol>& reader) noexcept
  {
    if (reader.held_)
      return TC_RESULT_ARGUMENT;
    return Protocol::acquire(&store_, &reader.held_);
  }
};

} // namespace detail
} // namespace tiny_crypto
#endif
