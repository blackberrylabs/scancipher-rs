//! Cipher suite table and protocol versions: the classification of
//! section 7.1 lives here, as data.

/// Protocol versions, wire codes.
pub const V_SSLV3: u16 = 0x0300;
pub const V_TLS10: u16 = 0x0301;
pub const V_TLS11: u16 = 0x0302;
pub const V_TLS12: u16 = 0x0303;
pub const V_TLS13: u16 = 0x0304;

/// How the report classifies an accepted suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteClass {
    /// RC4, 3DES, NULL, EXPORT: High.
    Weak,
    /// No ephemeral key exchange, no forward secrecy: Medium.
    NoForwardSecrecy,
    /// ECDHE, DHE, and every TLS 1.3 suite: Info, positive mention.
    ForwardSecret,
}

/// One known cipher suite.
#[derive(Debug, Clone, Copy)]
pub struct Suite {
    pub code: u16,
    pub name: &'static str,
    pub class: SuiteClass,
}

/// The offered suite list for SSLv3 to TLS 1.2: the classification
/// set of section 7.1. The order is fixed; the server picks its own
/// preference among what is offered.
pub const SUITES_12: &[Suite] = &[
    // TLS 1.3 suites ride in the same list field; a pre-1.3 server
    // ignores them.
    Suite {
        code: 0x1301,
        name: "TLS_AES_128_GCM_SHA256",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0x1302,
        name: "TLS_AES_256_GCM_SHA384",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0x1303,
        name: "TLS_CHACHA20_POLY1305_SHA256",
        class: SuiteClass::ForwardSecret,
    },
    // Forward-secret ECDHE suites.
    Suite {
        code: 0xC02B,
        name: "ECDHE-ECDSA-AES128-GCM-SHA256",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0xC02C,
        name: "ECDHE-ECDSA-AES256-GCM-SHA384",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0xC023,
        name: "ECDHE-ECDSA-AES128-CBC-SHA256",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0xC027,
        name: "ECDHE-ECDSA-AES256-CBC-SHA384",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0xC02F,
        name: "ECDHE-RSA-AES128-GCM-SHA256",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0xC030,
        name: "ECDHE-RSA-AES256-GCM-SHA384",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0xC013,
        name: "ECDHE-RSA-AES128-CBC-SHA",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0xC014,
        name: "ECDHE-RSA-AES256-CBC-SHA",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0xCCA9,
        name: "ECDHE-ECDSA-CHACHA20-POLY1305",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0xCCA8,
        name: "ECDHE-RSA-CHACHA20-POLY1305",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0x0039,
        name: "DHE-RSA-AES128-CBC-SHA",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0x006B,
        name: "DHE-RSA-AES128-GCM-SHA256",
        class: SuiteClass::ForwardSecret,
    },
    // Static key exchange: no forward secrecy.
    Suite {
        code: 0x002F,
        name: "AES128-SHA",
        class: SuiteClass::NoForwardSecrecy,
    },
    Suite {
        code: 0x0035,
        name: "AES256-SHA",
        class: SuiteClass::NoForwardSecrecy,
    },
    Suite {
        code: 0x003C,
        name: "AES128-SHA256",
        class: SuiteClass::NoForwardSecrecy,
    },
    Suite {
        code: 0x003D,
        name: "AES256-SHA256",
        class: SuiteClass::NoForwardSecrecy,
    },
    Suite {
        code: 0x009C,
        name: "AES128-GCM-SHA256",
        class: SuiteClass::NoForwardSecrecy,
    },
    Suite {
        code: 0x009D,
        name: "AES256-GCM-SHA384",
        class: SuiteClass::NoForwardSecrecy,
    },
    // Broken algorithms: RC4, 3DES, NULL, EXPORT.
    Suite {
        code: 0x0004,
        name: "RC4-MD5",
        class: SuiteClass::Weak,
    },
    Suite {
        code: 0x0005,
        name: "RC4-SHA",
        class: SuiteClass::Weak,
    },
    Suite {
        code: 0xC005,
        name: "ECDHE-ECDSA-RC4-SHA",
        class: SuiteClass::Weak,
    },
    Suite {
        code: 0xC011,
        name: "ECDHE-RSA-RC4-SHA",
        class: SuiteClass::Weak,
    },
    Suite {
        code: 0x000A,
        name: "DES-CBC3-SHA",
        class: SuiteClass::Weak,
    },
    Suite {
        code: 0x0016,
        name: "EDH-RSA-DES-CBC3-SHA",
        class: SuiteClass::Weak,
    },
    Suite {
        code: 0xC00C,
        name: "ECDH-ECDSA-DES-CBC3-SHA",
        class: SuiteClass::Weak,
    },
    Suite {
        code: 0x0002,
        name: "NULL-SHA",
        class: SuiteClass::Weak,
    },
    Suite {
        code: 0x003B,
        name: "NULL-SHA256",
        class: SuiteClass::Weak,
    },
    Suite {
        code: 0x0003,
        name: "EXP-RC2-CBC-MD5",
        class: SuiteClass::Weak,
    },
    Suite {
        code: 0x0006,
        name: "EXP-RC4-MD5",
        class: SuiteClass::Weak,
    },
    Suite {
        code: 0x0008,
        name: "EXP-DES-CBC-SHA",
        class: SuiteClass::Weak,
    },
    Suite {
        code: 0x000B,
        name: "EXP-DH-DSS-DES-CBC-SHA",
        class: SuiteClass::Weak,
    },
];

/// The offered suite list for TLS 1.3.
pub const SUITES_13: &[Suite] = &[
    Suite {
        code: 0x1301,
        name: "TLS_AES_128_GCM_SHA256",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0x1302,
        name: "TLS_AES_256_GCM_SHA384",
        class: SuiteClass::ForwardSecret,
    },
    Suite {
        code: 0x1303,
        name: "TLS_CHACHA20-POLY1305_SHA256",
        class: SuiteClass::ForwardSecret,
    },
];

/// The suites offered for one protocol version.
pub fn suites_for(version: u16) -> &'static [Suite] {
    if version == V_TLS13 {
        SUITES_13
    } else {
        SUITES_12
    }
}

/// Look one suite up by code.
pub fn lookup(code: u16) -> Option<&'static Suite> {
    SUITES_12
        .iter()
        .chain(SUITES_13.iter())
        .find(|s| s.code == code)
}

/// Human name of a protocol version.
pub fn version_name(version: u16) -> &'static str {
    match version {
        V_SSLV3 => "SSLv3",
        V_TLS10 => "TLS 1.0",
        V_TLS11 => "TLS 1.1",
        V_TLS12 => "TLS 1.2",
        V_TLS13 => "TLS 1.3",
        _ => "unknown",
    }
}
