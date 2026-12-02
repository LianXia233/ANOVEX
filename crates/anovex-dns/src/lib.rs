//! Native DNS engine for anovex.
//!
//! Everything here is implemented from the protocol specifications: the wire codec,
//! transports (UDP/TCP/DoT/DoH), the cache with request coalescing, rule-based routing,
//! the server side and FakeIP allocation. No external resolver is used as a backend.

pub mod audit;
pub mod cache;
pub mod cache_file;
pub mod client;
pub mod doh;
pub mod engine;
pub mod fakeip;
pub mod group;
pub mod hosts;
pub mod message;
pub mod name;
pub mod record;
pub mod resolver;
pub mod reverse;
pub mod router;
pub mod server;
pub mod tls_client;

pub use message::{Header, Message, ParseError, Question, Record, ResponseCode};
pub use name::{Name, NameError};
pub use record::{RData, RecordType};
