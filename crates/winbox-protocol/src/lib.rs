#![forbid(unsafe_code)]
#![doc = "Clean-room MikroTik WinBox (M2 / EC-SRP5) and MNDP protocol library and async client. MIT licensed."]

pub mod client;
pub mod crypto;
pub mod error;
pub mod framing;
pub mod hexutil;
pub mod jg;
pub mod m2;
pub mod mndp;

pub use client::{decompress_gzip, Client};
pub use error::{Error, Result};
pub use m2::{Field, Message, Value};
