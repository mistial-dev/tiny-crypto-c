// SPDX-License-Identifier: GPL-2.0-or-later
use super::{ccl_status, CclError, Fascn, Publication};
use crate::{span, Error};
use core::{
    cell::UnsafeCell,
    marker::PhantomData,
    mem::MaybeUninit,
    ptr::{self, NonNull},
};
use tiny_crypto_c_sys as sys;

/// Storage for a staged, current or retired list. The store borrows the slots
/// so a native reader can keep a stable reference until it is released.
pub struct SnapshotSlot<'image> {
    native: UnsafeCell<sys::TC_TWIC_CCL_snapshot>,
    image: UnsafeCell<sys::TC_bytes>,
    borrowed: PhantomData<&'image [u8]>,
}

const EMPTY_SLOT: sys::TC_TWIC_CCL_snapshot = sys::TC_TWIC_CCL_snapshot {
    index: sys::TC_TWIC_CCL_index {
        source: sys::TC_TWIC_CCL_source {
            context: ptr::null_mut(),
            count: 0,
            read: None,
        },
    },
    metadata: sys::TC_TWIC_CCL_metadata {
        published_at: 0,
        received_at: 0,
    },
    readers: 0,
    state: sys::TC_snapshot_state_TC_SNAPSHOT_FREE,
};

impl SnapshotSlot<'_> {
    pub const fn new() -> Self {
        Self {
            native: UnsafeCell::new(EMPTY_SLOT),
            image: UnsafeCell::new(sys::TC_bytes {
                data: ptr::null(),
                length: 0,
            }),
            borrowed: PhantomData,
        }
    }
}

impl Default for SnapshotSlot<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// A publication store backed by caller-owned slots and packed key images.
///
/// Use two or more slots to stage a replacement while a list is current.
/// Held readers keep their slot until dropped. All store operations are
/// synchronous, and the store and its handles are confined to one thread.
///
/// ```
/// use tiny_crypto_rust::twic_ccl::{CclError, Publication, SnapshotSlot, SnapshotStore};
///
/// # fn main() -> Result<(), CclError> {
/// let verified_image = [0x11; 25];
/// let mut slots = [SnapshotSlot::new(), SnapshotSlot::new()];
/// let lists = SnapshotStore::new(&mut slots);
/// let revision = lists.revision();
/// let publication = Publication { published_at: 100, received_at: 101 };
/// let replacement = lists.prepare(&verified_image, 64, publication)?;
/// // Persist the verified image and publication floor before publishing.
/// replacement.publish(revision)?;
/// assert!(lists.acquire()?.contains(&verified_image, 1)?);
/// # Ok(())
/// # }
/// ```
pub struct SnapshotStore<'slots, 'image> {
    native: UnsafeCell<sys::TC_TWIC_CCL_store>,
    slots: &'slots [SnapshotSlot<'image>],
}

impl<'slots, 'image> SnapshotStore<'slots, 'image> {
    /// Borrow the slots and start without an active list.
    pub fn new(slots: &'slots mut [SnapshotSlot<'image>]) -> Self {
        for slot in slots.iter_mut() {
            *slot = SnapshotSlot::new();
        }
        Self {
            native: UnsafeCell::new(sys::TC_TWIC_CCL_store {
                current: ptr::null_mut(),
                revision: 0,
            }),
            slots,
        }
    }

    /// Revision to pass when publishing a candidate.
    pub fn revision(&self) -> usize {
        unsafe { (*self.native.get()).revision }
    }

    /// Stage a sorted key image tied to a completed, authenticated import.
    ///
    /// The packed image must remain readable for the lifetime of the slots.
    /// The application checks freshness and persists the image and rollback
    /// floor before calling [PreparedSnapshot::publish].
    pub fn prepare(
        &self,
        packed_keys: &'image [u8],
        max_records: usize,
        publication: Publication,
    ) -> Result<PreparedSnapshot<'_, 'slots, 'image>, CclError> {
        let slot = self
            .slots
            .iter()
            .find(|slot| unsafe {
                (*slot.native.get()).state == sys::TC_snapshot_state_TC_SNAPSHOT_FREE
            })
            .ok_or(Error::Limit)?;
        // Only a free slot can change its descriptor. The C index borrows it
        // until the slot is recycled, and its bytes are bound by 'image.
        unsafe { *slot.image.get() = span(packed_keys) };
        let mut index = MaybeUninit::uninit();
        ccl_status(unsafe {
            sys::tc_twic_ccl_index_from_memory(slot.image.get(), max_records, index.as_mut_ptr())
        })?;
        ccl_status(unsafe {
            sys::TC_TWIC_CCL_store_prepare(slot.native.get(), index.as_ptr(), &publication.native())
        })?;
        Ok(PreparedSnapshot {
            store: self,
            slot,
            prepared: true,
        })
    }

    /// Hold the current snapshot until the returned reader is dropped.
    pub fn acquire(&self) -> Result<Snapshot<'_, 'slots, 'image>, CclError> {
        let mut slot = ptr::null_mut();
        ccl_status(unsafe { sys::TC_TWIC_CCL_store_acquire(self.native.get(), &mut slot) })?;
        let slot = NonNull::new(slot).ok_or(Error::NativeFailure)?;
        Ok(Snapshot {
            slot,
            store: PhantomData,
        })
    }
}

impl Drop for SnapshotStore<'_, '_> {
    fn drop(&mut self) {
        // All usable reader and prepared handles borrow the store. Resetting
        // the slots also clears references left by a deliberately forgotten handle.
        for slot in self.slots {
            unsafe {
                *slot.native.get() = EMPTY_SLOT;
                *slot.image.get() = sys::TC_bytes {
                    data: ptr::null(),
                    length: 0,
                };
            }
        }
    }
}

/// A validated candidate. Dropping it discards an unpublished list.
pub struct PreparedSnapshot<'store, 'slots, 'image> {
    store: &'store SnapshotStore<'slots, 'image>,
    slot: &'store SnapshotSlot<'image>,
    prepared: bool,
}

impl PreparedSnapshot<'_, '_, '_> {
    /// Publish at the observed revision. Failure leaves the current list
    /// in place and discards this candidate.
    pub fn publish(mut self, revision: usize) -> Result<(), CclError> {
        ccl_status(unsafe {
            sys::TC_TWIC_CCL_store_publish(
                self.store.native.get(),
                revision,
                self.slot.native.get(),
            )
        })?;
        self.prepared = false;
        Ok(())
    }
}

impl Drop for PreparedSnapshot<'_, '_, '_> {
    fn drop(&mut self) {
        if self.prepared {
            unsafe { sys::TC_TWIC_CCL_store_discard(self.slot.native.get()) };
        }
    }
}

/// A retained reader for one published list. A replacement marks it stale.
pub struct Snapshot<'store, 'slots, 'image> {
    slot: NonNull<sys::TC_TWIC_CCL_snapshot>,
    store: PhantomData<&'store SnapshotStore<'slots, 'image>>,
}

impl Snapshot<'_, '_, '_> {
    /// Look up one FASC-N. A retired reader returns [CclError::Stale].
    pub fn contains(&self, fascn: &Fascn, max_reads: usize) -> Result<bool, CclError> {
        let mut listed = 0;
        ccl_status(unsafe {
            sys::TC_TWIC_CCL_snapshot_contains(
                self.slot.as_ptr(),
                span(fascn),
                max_reads,
                &mut listed,
            )
        })?;
        Ok(listed != 0)
    }

    /// Publication metadata associated with this reader's list.
    pub fn publication(&self) -> Publication {
        let metadata = unsafe { &(*self.slot.as_ptr()).metadata };
        Publication {
            published_at: metadata.published_at,
            received_at: metadata.received_at,
        }
    }
}

impl Drop for Snapshot<'_, '_, '_> {
    fn drop(&mut self) {
        unsafe { sys::TC_TWIC_CCL_store_release(self.slot.as_ptr()) };
    }
}
