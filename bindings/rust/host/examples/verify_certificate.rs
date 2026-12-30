// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Validate a DER certificate under one trust anchor and its CRL.
//!
//! Arguments: anchor.der crl.der certificate.der year month day. The evaluation
//! time is midnight UTC on that date.

use std::{error::Error, fs};
use tiny_crypto_host::{
    ffi,
    validation::{Trust, UtcTime},
};

const USAGE: &str = "usage: verify_certificate anchor.der crl.der certificate.der year month day";

fn main() -> Result<(), Box<dyn Error>> {
    if !ffi::layouts_match() {
        return Err("the installed library differs from these declarations".into());
    }
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [anchor, crl, certificate, year, month, day] = arguments.as_slice() else {
        return Err(USAGE.into());
    };
    let at = UtcTime {
        year: year.parse()?,
        month: month.parse()?,
        day: day.parse()?,
        hour: 0,
        minute: 0,
        second: 0,
    };
    let anchor = fs::read(anchor)?;
    let crl = fs::read(crl)?;
    let certificate = fs::read(certificate)?;

    let anchors = [anchor.as_slice()];
    let crls = [crl.as_slice()];
    let mut trust = Trust::new(&anchors, at);
    // Trust::new requires revocation evidence for every path member.
    trust.crls = &crls;
    let report = trust.validate_certificate(&certificate)?;
    println!("valid, anchor index {:?}", report.anchor_index);
    Ok(())
}
