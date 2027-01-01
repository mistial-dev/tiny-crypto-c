// SPDX-License-Identifier: GPL-2.0-or-later
//! Caller-owned state can move between tasks and sit behind a
//! critical_section mutex, which needs [Send].

use tiny_crypto_rust as tc;

fn send<T: Send>() {}

#[test]
fn caller_owned_state_is_send() {
    send::<tc::Error>();
    send::<tc::Verdict>();
    #[cfg(tc_drbg)]
    send::<tc::drbg::Drbg<'static>>();
    #[cfg(any(tc_capability = "scp03-host-core", tc_capability = "scp03-card-core"))]
    {
        #[cfg(tc_capability = "scp03-host-core")]
        send::<tc::scp03::ActiveHost<'static>>();
        #[cfg(tc_capability = "scp03-card-core")]
        send::<tc::scp03::ActiveCard<'static>>();
    }
    #[cfg(tc_capability = "scp11-host-core")]
    {
        send::<tc::scp11::HostHandshake<'static>>();
        send::<tc::scp11::ActiveHost<'static>>();
        send::<tc::scp11::PendingHostResponse<'static>>();
        send::<tc::scp11::HandshakeWorkspace<'static>>();
    }
    #[cfg(tc_capability = "scp11-card-core")]
    {
        send::<tc::scp11::CardHandshake<'static>>();
        send::<tc::scp11::CardPolicy<'static>>();
        send::<tc::scp11::ProvisionalCard<'static>>();
        send::<tc::scp11::ActiveCard<'static>>();
        send::<tc::scp11::PendingCardResponse<'static>>();
    }
    #[cfg(any(tc_scp01, tc_scp02))]
    {
        send::<tc::scp_tdea::SessionStorage>();
        send::<tc::scp_tdea::Workspace>();
    }
    #[cfg(tc_scp_tdea_host)]
    send::<tc::scp_tdea::Host<'static>>();
    #[cfg(tc_scp_tdea_card)]
    send::<tc::scp_tdea::Card<'static>>();
    #[cfg(tc_capability = "osdp-sc")]
    send::<tc::osdp_sc::SessionStorage>();
    #[cfg(tc_capability = "osdp-sc")]
    {
        send::<tc::osdp_sc::Channel<'static>>();
        send::<tc::osdp_sc::AcuChallenge<'static>>();
        send::<tc::osdp_sc::PdChallenge<'static>>();
    }
    #[cfg(tc_piv_sm_link)]
    send::<tc::piv::secure::SecureScratch<'static>>();
    #[cfg(tc_piv_key_proof)]
    send::<tc::piv::key_proof::Workspace>();
    #[cfg(tc_piv_link)]
    send::<tc::piv::LinkWorkspace>();
    #[cfg(tc_key_challenge)]
    {
        send::<tc::x509::challenge::Workspace>();
        send::<tc::x509::challenge::Pending<'static, 'static>>();
    }
    #[cfg(tc_x509_native_provider)]
    send::<tc::x509::NativeVerifier>();
    #[cfg(tc_ec_verify)]
    send::<tc::ec::VerificationWorkspace>();
    #[cfg(tc_x509_path)]
    {
        send::<tc::x509::path::PathWorkspace<'static>>();
        send::<tc::x509::path::PathStorage>();
    }
    #[cfg(tc_capability = "gzip-decode")]
    send::<tc::gzip::Workspace>();
}
