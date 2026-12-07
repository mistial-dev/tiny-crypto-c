// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_piv_inventory)]

use core::num::NonZeroUsize;
use tiny_crypto_rust::piv::{
    inventory::{Options, Slot},
    CardError, Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, Transport,
    TransportError, SHORT_COMMAND_SCRATCH_BYTES,
};

fn options(interface: Interface) -> LinkOptions {
    LinkOptions::new(
        interface,
        LengthFormat::Short,
        NonZeroUsize::new(64).unwrap(),
    )
}

struct NoExchange;

impl Transport for NoExchange {
    fn exchange(&mut self, _: &[u8], _: &mut [u8]) -> Result<usize, TransportError> {
        Err(TransportError)
    }
}

#[test]
fn requires_a_selected_application_before_reading() {
    let mut transport = NoExchange;
    let mut scratch = [0; SHORT_COMMAND_SCRATCH_BYTES];
    let mut workspace = LinkWorkspace::new();
    let mut link = Link::new(
        &mut workspace,
        &mut transport,
        &mut scratch,
        options(Interface::Contact),
    )
    .unwrap();
    let mut slots = [const { Slot::new() }; 36];
    let mut pool = [0xee; 512];
    let mut work = 100;
    assert!(matches!(
        link.read_inventory(Options::default(), &mut slots, &mut pool, &mut work),
        Err(CardError::Refused)
    ));
    assert_eq!(work, 100);
    assert_eq!(pool, [0xee; 512]);
}

#[cfg(any(
    all(tc_capability = "piv-select", tc_capability = "piv-inventory"),
    tc_capability = "twic-select"
))]
mod replay {
    use super::*;
    #[cfg(any(
        all(tc_capability = "piv-select", tc_capability = "piv-inventory"),
        all(tc_capability = "twic-select", tc_capability = "twic-inventory-nexgen")
    ))]
    use tiny_crypto_rust::piv::{
        catalog::{Access, Catalog, ObjectKind},
        inventory::State,
    };

    struct Transcript<'a> {
        selected: &'a [u8],
        select: &'a [u8],
        steps: Vec<(Vec<u8>, &'static [u8])>,
        sent: usize,
    }

    impl Transport for Transcript<'_> {
        fn exchange(&mut self, apdu: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
            let (expected, data) = if self.sent == 0 {
                (self.select, self.selected)
            } else {
                let (expected, data) = self.steps.get(self.sent - 1).ok_or(TransportError)?;
                (expected.as_slice(), *data)
            };
            if apdu != expected || response.len() < data.len() {
                return Err(TransportError);
            }
            self.sent += 1;
            response[..data.len()].copy_from_slice(data);
            Ok(data.len())
        }
    }

    #[cfg(any(
        all(tc_capability = "piv-select", tc_capability = "piv-inventory"),
        all(tc_capability = "twic-select", tc_capability = "twic-inventory-nexgen")
    ))]
    fn get_data(tag: &[u8]) -> Vec<u8> {
        let length = tag.len() as u8;
        let mut apdu = vec![0x00, 0xcb, 0x3f, 0xff, length + 2, 0x5c, length];
        apdu.extend_from_slice(tag);
        apdu.push(0);
        apdu
    }

    #[cfg(all(tc_capability = "piv-select", tc_capability = "piv-inventory"))]
    #[test]
    fn piv_inventory_reports_access_and_releases_sensitive_pool() {
        let steps = Catalog::Piv
            .entries()
            .filter(|entry| entry.contact == Access::Always)
            .map(|entry| {
                let response: &[u8] = match entry.kind {
                    ObjectKind::CardCapabilityContainer => b"\x53\x02\xf0\x00\x90\x00",
                    ObjectKind::Chuid => b"\x53\x00\x90\x00",
                    ObjectKind::Security => b"\x69\x82",
                    _ => b"\x6a\x82",
                };
                (get_data(entry.tag), response)
            })
            .collect();
        let mut transcript = Transcript {
            select: b"\x00\xa4\x04\x00\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x00",
            selected: b"\x61\x16\x4f\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x79\x07\x4f\x05\xa0\x00\x00\x03\x08\x90\x00",
            steps,
            sent: 0,
        };
        let mut scratch = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut workspace = LinkWorkspace::new();
        let mut link = Link::new(
            &mut workspace,
            &mut transcript,
            &mut scratch,
            options(Interface::Contact),
        )
        .unwrap();
        link.select_piv(&mut [0; 256]).unwrap();
        let mut slots = [const { Slot::new() }; 36];
        let mut pool = [0xee; 512];
        let mut work = 200;
        assert!(matches!(
            link.read_inventory(Options::default(), &mut slots[..35], &mut pool, &mut work),
            Err(CardError::Library(tiny_crypto_rust::Error::Limit))
        ));
        assert_eq!(work, 200);
        assert_eq!(pool, [0xee; 512]);
        let inventory = link
            .read_inventory(Options::default(), &mut slots, &mut pool, &mut work)
            .unwrap();
        assert_eq!(inventory.len(), Catalog::Piv.len());
        assert_eq!(inventory.retained_bytes(), 6);
        assert_eq!(work, 200 - 36 - 6);
        assert_eq!(inventory.get(0).unwrap().unwrap().value, [0xf0, 0]);
        assert_eq!(inventory.find(0x3000).unwrap().unwrap().state, State::Empty);
        assert_eq!(
            inventory.find(0x0101).unwrap().unwrap().state,
            State::Absent
        );
        assert_eq!(
            inventory.find(0x1018).unwrap().unwrap().state,
            State::Skipped
        );
        let states = inventory
            .iter()
            .map(|object| object.unwrap().state)
            .collect::<Vec<_>>();
        assert!(states.contains(&State::Denied));
        assert!(states.contains(&State::Restricted));
        drop(inventory);
        assert_eq!(&pool[..6], &[0; 6]);
        drop(link);
        assert_eq!(transcript.sent, 1 + transcript.steps.len());
    }

    #[cfg(all(tc_capability = "piv-select", tc_capability = "piv-inventory"))]
    #[test]
    fn interrupted_inventory_discards_partial_objects_and_stops_the_link() {
        struct Interrupted(Transcript<'static>);
        impl Transport for Interrupted {
            fn exchange(
                &mut self,
                apdu: &[u8],
                response: &mut [u8],
            ) -> Result<usize, TransportError> {
                if self.0.sent == 2 {
                    assert_eq!(apdu[1], 0xcb);
                    response.fill(0xa5);
                    panic!("inventory transport interrupted");
                }
                self.0.exchange(apdu, response)
            }
        }

        let first = Catalog::Piv
            .entries()
            .find(|entry| entry.contact == Access::Always)
            .unwrap();
        let mut transport = Interrupted(Transcript {
            select: b"\x00\xa4\x04\x00\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x00",
            selected: b"\x61\x16\x4f\x0b\xa0\x00\x00\x03\x08\x00\x00\x10\x00\x01\x00\x79\x07\x4f\x05\xa0\x00\x00\x03\x08\x90\x00",
            steps: vec![(get_data(first.tag), b"\x53\x02\xf0\x00\x90\x00")],
            sent: 0,
        });
        let mut scratch = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut workspace = LinkWorkspace::new();
        let mut link = Link::new(
            &mut workspace,
            &mut transport,
            &mut scratch,
            options(Interface::Contact),
        )
        .unwrap();
        link.select_piv(&mut [0; 256]).unwrap();
        let mut slots = [const { Slot::new() }; 36];
        let mut pool = [0xee; 512];
        let mut work = 200;
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = link.read_inventory(Options::default(), &mut slots, &mut pool, &mut work);
        }))
        .unwrap_err();
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"inventory transport interrupted")
        );
        assert_eq!(pool, [0; 512]);
        assert!(link.select_piv(&mut [0; 256]).is_err());
    }

    #[cfg(tc_capability = "twic-select")]
    #[test]
    fn nexgen_read_requires_its_own_selector() {
        use tiny_crypto_rust::piv::TwicCompatibility;
        let mut transcript = Transcript {
            select: b"\x00\xa4\x04\x00\x09\xa0\x00\x00\x03\x67\x20\x00\x00\x01\x00",
            selected: b"\x61\x14\x4f\x0b\xa0\x00\x00\x03\x67\x20\x00\x00\x01\x01\x03\x79\x05\x4f\x03\xa0\x00\x00\x90\x00",
            steps: vec![],
            sent: 0,
        };
        #[cfg(tc_capability = "twic-inventory-nexgen")]
        {
            transcript.steps = Catalog::TwicNexgen
                .entries()
                .filter(|entry| entry.contactless == Access::Always)
                .map(|entry| {
                    let response: &[u8] = match entry.container_id {
                        0x6011 => b"\x90\x00",
                        0x6012 => b"\x6a\x88",
                        _ => b"\x53\x02\x30\x00\x90\x00",
                    };
                    (get_data(entry.tag), response)
                })
                .collect();
        }
        let mut scratch = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut workspace = LinkWorkspace::new();
        let mut link = Link::new(
            &mut workspace,
            &mut transcript,
            &mut scratch,
            options(Interface::Contactless),
        )
        .unwrap();
        link.select_twic(TwicCompatibility::Strict, &mut [0; 256])
            .unwrap();
        let mut slots = [const { Slot::new() }; 12];
        let mut pool = [0xee; 640];
        let result = link.read_inventory(Options::default(), &mut slots, &mut pool, &mut 200);
        #[cfg(tc_capability = "twic-inventory-nexgen")]
        {
            let inventory = result.unwrap();
            assert_eq!(inventory.len(), 12);
            let personal = inventory.find(0x6011).unwrap().unwrap();
            assert_eq!(personal.state, State::Empty);
            assert!(personal.encoded.is_empty());
            assert_eq!(
                inventory.find(0x6012).unwrap().unwrap().status,
                Some(0x6a88)
            );
            let secret = inventory
                .iter()
                .map(Result::unwrap)
                .find(|object| object.entry.kind == ObjectKind::TwicPrivacyKey)
                .unwrap();
            assert_eq!(secret.state, State::Restricted);
        }
        #[cfg(not(tc_capability = "twic-inventory-nexgen"))]
        assert!(matches!(
            result,
            Err(CardError::Library(tiny_crypto_rust::Error::Unsupported))
        ));
        drop(link);
        assert_eq!(transcript.sent, 1 + transcript.steps.len());
    }
}
