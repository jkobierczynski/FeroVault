// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Device pairing (step 1i): a new device proves it knows a short code an
//! administrator was shown, and the server proves the same, without the
//! code ever crossing the network.
//!
//! The code is 8 digits, too few to survive an offline guessing attack.
//! So the two sides run SPAKE2 (a password-authenticated key exchange) on
//! it: someone in the middle learns nothing to test guesses against, and
//! each online try costs one of the pairing's few attempts.
//!
//! The device does not trust the server's TLS certificate yet, so both
//! confirmations also cover the SHA-256 of the certificate the device saw.
//! A machine in the middle that ends the TLS connection itself shows a
//! different certificate, and the server refuses the confirmation.
//!
//! 1. The device: [`Device::start`] with the code, sends the message.
//! 2. The server: [`Server::start`] with the code, sends its message, then
//!    [`Server::finish`] with the device's message.
//! 3. The device: [`Device::finish`] with the server's message, sends
//!    [`Key::device_confirm`] over its request.
//! 4. The server checks it with [`Key::check_device`] and answers with
//!    [`Key::server_confirm`] over its answer, which the device checks
//!    with [`Key::check_server`] before it trusts anything in it.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};

/// Digits in a pairing code.
pub const CODE_DIGITS: usize = 8;

const ID_DEVICE: &[u8] = b"ferovault device";
const ID_SERVER: &[u8] = b"ferovault server";
const LABEL_DEVICE: &[u8] = b"ferovault pairing v1: device confirms";
const LABEL_SERVER: &[u8] = b"ferovault pairing v1: server confirms";

/// Pairing failed.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The other side's message is not a SPAKE2 message.
    BadMessage,
    /// The other side does not know the code, or sees another certificate.
    Mismatch,
    /// Not a code of [`CODE_DIGITS`] digits.
    BadCode,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::BadMessage => "not a pairing message",
            Self::Mismatch => "the pairing code or the server certificate does not match",
            Self::BadCode => "a pairing code is 8 digits",
        })
    }
}

impl std::error::Error for Error {}

/// The code with spaces and dashes removed, checked.
pub fn normalise_code(code: &str) -> Result<String, Error> {
    let c: String = code.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
    if c.len() == CODE_DIGITS && c.bytes().all(|b| b.is_ascii_digit()) {
        Ok(c)
    } else {
        Err(Error::BadCode)
    }
}

fn password(code: &str) -> Result<Password, Error> {
    Ok(Password::new(normalise_code(code)?.as_bytes()))
}

/// The device's half of a pairing in progress.
pub struct Device(Spake2<Ed25519Group>);

impl Device {
    /// Start with the code; send the message to the server.
    pub fn start(code: &str) -> Result<(Self, Vec<u8>), Error> {
        let (s, msg) = Spake2::<Ed25519Group>::start_a(
            &password(code)?,
            &Identity::new(ID_DEVICE),
            &Identity::new(ID_SERVER),
        );
        Ok((Self(s), msg))
    }

    /// The shared key, from the server's message.
    pub fn finish(self, server_msg: &[u8]) -> Result<Key, Error> {
        self.0
            .finish(server_msg)
            .map(Key)
            .map_err(|_| Error::BadMessage)
    }
}

/// The server's half of a pairing in progress.
pub struct Server(Spake2<Ed25519Group>);

impl Server {
    /// Start with the code; send the message to the device.
    pub fn start(code: &str) -> Result<(Self, Vec<u8>), Error> {
        let (s, msg) = Spake2::<Ed25519Group>::start_b(
            &password(code)?,
            &Identity::new(ID_DEVICE),
            &Identity::new(ID_SERVER),
        );
        Ok((Self(s), msg))
    }

    /// The shared key, from the device's message. A device with another
    /// code gets another key; that shows only at the confirmation.
    pub fn finish(self, device_msg: &[u8]) -> Result<Key, Error> {
        self.0
            .finish(device_msg)
            .map(Key)
            .map_err(|_| Error::BadMessage)
    }
}

/// The key both sides share when they used the same code.
pub struct Key(Vec<u8>);

impl Key {
    fn mac(&self, label: &[u8], cert_sha256: &[u8; 32], data: &[u8]) -> [u8; 32] {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("any key length");
        m.update(label);
        m.update(cert_sha256);
        m.update(&Sha256::digest(data));
        m.finalize().into_bytes().into()
    }

    /// The device's confirmation over its request `data`, for the server
    /// certificate it saw.
    pub fn device_confirm(&self, cert_sha256: &[u8; 32], data: &[u8]) -> [u8; 32] {
        self.mac(LABEL_DEVICE, cert_sha256, data)
    }

    /// The server's confirmation over its answer `data`, for its own
    /// certificate.
    pub fn server_confirm(&self, cert_sha256: &[u8; 32], data: &[u8]) -> [u8; 32] {
        self.mac(LABEL_SERVER, cert_sha256, data)
    }

    /// Check the device's confirmation against the server's own certificate.
    pub fn check_device(
        &self,
        cert_sha256: &[u8; 32],
        data: &[u8],
        got: &[u8],
    ) -> Result<(), Error> {
        same(&self.device_confirm(cert_sha256, data), got)
    }

    /// Check the server's confirmation against the certificate the device saw.
    pub fn check_server(
        &self,
        cert_sha256: &[u8; 32],
        data: &[u8],
        got: &[u8],
    ) -> Result<(), Error> {
        same(&self.server_confirm(cert_sha256, data), got)
    }
}

fn same(want: &[u8; 32], got: &[u8]) -> Result<(), Error> {
    let ok = got.len() == 32 && want.iter().zip(got).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0;
    if ok { Ok(()) } else { Err(Error::Mismatch) }
}

/// Lower-case hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Bytes from hex.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// SHA-256.
pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: [u8; 32] = [7; 32];

    fn run(dev_code: &str, srv_code: &str, dev_fp: [u8; 32]) -> Result<(), Error> {
        let (d, dm) = Device::start(dev_code)?;
        let (s, sm) = Server::start(srv_code)?;
        let sk = s.finish(&dm)?;
        let dk = d.finish(&sm)?;
        let c = dk.device_confirm(&dev_fp, b"request");
        sk.check_device(&FP, b"request", &c)?;
        let sc = sk.server_confirm(&FP, b"answer");
        dk.check_server(&dev_fp, b"answer", &sc)
    }

    #[test]
    fn the_same_code_pairs() {
        assert_eq!(run("1234 5678", "12345678", FP), Ok(()));
    }

    #[test]
    fn another_code_does_not() {
        assert_eq!(run("12345679", "12345678", FP), Err(Error::Mismatch));
    }

    #[test]
    fn another_certificate_does_not() {
        // A machine in the middle ending TLS itself: the device saw its
        // certificate, not the server's.
        assert_eq!(run("12345678", "12345678", [8; 32]), Err(Error::Mismatch));
    }

    #[test]
    fn a_changed_request_does_not() {
        let (d, dm) = Device::start("12345678").unwrap();
        let (s, sm) = Server::start("12345678").unwrap();
        let sk = s.finish(&dm).unwrap();
        let dk = d.finish(&sm).unwrap();
        let c = dk.device_confirm(&FP, b"csr A");
        assert_eq!(sk.check_device(&FP, b"csr B", &c), Err(Error::Mismatch));
        assert_eq!(
            sk.check_device(&FP, b"csr A", &c[..31]),
            Err(Error::Mismatch)
        );
    }

    #[test]
    fn codes_are_checked() {
        assert!(Device::start("1234567").is_err());
        assert!(Device::start("1234567a").is_err());
        assert_eq!(normalise_code("1234-5678").unwrap(), "12345678");
        assert_eq!(unhex(&hex(&[0, 255, 16])).unwrap(), vec![0, 255, 16]);
        assert!(unhex("abc").is_none() && unhex("zz").is_none());
    }
}
