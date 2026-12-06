//! Network audit (specification 7): raw record layer, ClientHello
//! construction, a fuzz-grade parser, suite classification,
//! enumeration in the manner of testssl.sh, and the chain
//! negotiation that feeds the audit.

pub mod audit;
pub mod cert;
pub mod enumerate;
pub mod hello;
pub mod parse;
pub mod record;
pub mod suites;
