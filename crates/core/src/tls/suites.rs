//! Cipher suite table and protocol versions: the classification of
//! section 7.1 lives here, as data. Every entry is transcribed from
//! the IANA registry (tls-parameters-4.csv) and named the way
//! `openssl ciphers -V 'ALL:COMPLEMENTOFALL:@SECLEVEL=0'` names it;
//! the unit test at the bottom pins the whole table against an
//! embedded copy of the registry.

/// Protocol versions, wire codes.
pub const V_SSLV3: u16 = 0x0300;
pub const V_TLS10: u16 = 0x0301;
pub const V_TLS11: u16 = 0x0302;
pub const V_TLS12: u16 = 0x0303;
pub const V_TLS13: u16 = 0x0304;

/// How the report classifies an accepted suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteClass {
    /// RC4, 3DES, DES, IDEA, NULL, EXPORT and anonymous key
    /// exchange, plus the identity cipher suites of RFC 9150: High.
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

/// One table entry, spelled short: the table is data, and long
/// Suite literals would bury the codes.
macro_rules! s {
    ($code:expr, $class:expr, $name:expr) => {
        Suite {
            code: $code,
            name: $name,
            class: $class,
        }
    };
}

/// The offered suite list for SSLv3 to TLS 1.2: the classification
/// set of section 7.1. The order is fixed; the server picks its own
/// preference among what is offered. The comment above each entry
/// is its IANA description (tls-parameters-4.csv); names follow
/// `openssl ciphers -V 'ALL:COMPLEMENTOFALL:@SECLEVEL=0'`.
pub const SUITES_12: &[Suite] = &[
    // TLS_AES_128_GCM_SHA256
    s!(0x1301, SuiteClass::ForwardSecret, "TLS_AES_128_GCM_SHA256"),
    // TLS_AES_256_GCM_SHA384
    s!(0x1302, SuiteClass::ForwardSecret, "TLS_AES_256_GCM_SHA384"),
    // TLS_CHACHA20_POLY1305_SHA256
    s!(
        0x1303,
        SuiteClass::ForwardSecret,
        "TLS_CHACHA20_POLY1305_SHA256"
    ),
    // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    s!(
        0xC02B,
        SuiteClass::ForwardSecret,
        "ECDHE-ECDSA-AES128-GCM-SHA256"
    ),
    // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    s!(
        0xC02C,
        SuiteClass::ForwardSecret,
        "ECDHE-ECDSA-AES256-GCM-SHA384"
    ),
    // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
    s!(
        0xC023,
        SuiteClass::ForwardSecret,
        "ECDHE-ECDSA-AES128-SHA256"
    ),
    // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
    s!(0xC027, SuiteClass::ForwardSecret, "ECDHE-RSA-AES128-SHA256"),
    // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    s!(
        0xC02F,
        SuiteClass::ForwardSecret,
        "ECDHE-RSA-AES128-GCM-SHA256"
    ),
    // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    s!(
        0xC030,
        SuiteClass::ForwardSecret,
        "ECDHE-RSA-AES256-GCM-SHA384"
    ),
    // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    s!(0xC013, SuiteClass::ForwardSecret, "ECDHE-RSA-AES128-SHA"),
    // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    s!(0xC014, SuiteClass::ForwardSecret, "ECDHE-RSA-AES256-SHA"),
    // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    s!(
        0xCCA9,
        SuiteClass::ForwardSecret,
        "ECDHE-ECDSA-CHACHA20-POLY1305"
    ),
    // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    s!(
        0xCCA8,
        SuiteClass::ForwardSecret,
        "ECDHE-RSA-CHACHA20-POLY1305"
    ),
    // TLS_DHE_RSA_WITH_AES_256_CBC_SHA
    s!(0x0039, SuiteClass::ForwardSecret, "DHE-RSA-AES256-SHA"),
    // TLS_DHE_RSA_WITH_AES_256_CBC_SHA256
    s!(0x006B, SuiteClass::ForwardSecret, "DHE-RSA-AES256-SHA256"),
    // TLS_RSA_WITH_AES_128_CBC_SHA
    s!(0x002F, SuiteClass::NoForwardSecrecy, "AES128-SHA"),
    // TLS_RSA_WITH_AES_256_CBC_SHA
    s!(0x0035, SuiteClass::NoForwardSecrecy, "AES256-SHA"),
    // TLS_RSA_WITH_AES_128_CBC_SHA256
    s!(0x003C, SuiteClass::NoForwardSecrecy, "AES128-SHA256"),
    // TLS_RSA_WITH_AES_256_CBC_SHA256
    s!(0x003D, SuiteClass::NoForwardSecrecy, "AES256-SHA256"),
    // TLS_RSA_WITH_AES_128_GCM_SHA256
    s!(0x009C, SuiteClass::NoForwardSecrecy, "AES128-GCM-SHA256"),
    // TLS_RSA_WITH_AES_256_GCM_SHA384
    s!(0x009D, SuiteClass::NoForwardSecrecy, "AES256-GCM-SHA384"),
    // TLS_RSA_WITH_RC4_128_MD5
    s!(0x0004, SuiteClass::Weak, "RC4-MD5"),
    // TLS_RSA_WITH_RC4_128_SHA
    s!(0x0005, SuiteClass::Weak, "RC4-SHA"),
    // TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA
    s!(
        0xC005,
        SuiteClass::NoForwardSecrecy,
        "ECDH-ECDSA-AES256-SHA"
    ),
    // TLS_ECDHE_RSA_WITH_RC4_128_SHA
    s!(0xC011, SuiteClass::Weak, "ECDHE-RSA-RC4-SHA"),
    // TLS_RSA_WITH_3DES_EDE_CBC_SHA
    s!(0x000A, SuiteClass::Weak, "DES-CBC3-SHA"),
    // TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA
    s!(0x0016, SuiteClass::Weak, "EDH-RSA-DES-CBC3-SHA"),
    // TLS_ECDH_RSA_WITH_RC4_128_SHA
    s!(0xC00C, SuiteClass::Weak, "ECDH-RSA-RC4-SHA"),
    // TLS_RSA_WITH_NULL_SHA
    s!(0x0002, SuiteClass::Weak, "NULL-SHA"),
    // TLS_RSA_WITH_NULL_SHA256
    s!(0x003B, SuiteClass::Weak, "NULL-SHA256"),
    // TLS_RSA_EXPORT_WITH_RC4_40_MD5
    s!(0x0003, SuiteClass::Weak, "EXP-RC4-MD5"),
    // TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5
    s!(0x0006, SuiteClass::Weak, "EXP-RC2-CBC-MD5"),
    // TLS_RSA_EXPORT_WITH_DES40_CBC_SHA
    s!(0x0008, SuiteClass::Weak, "EXP-DES-CBC-SHA"),
    // TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA
    s!(0x000B, SuiteClass::Weak, "EXP-DH-DSS-DES-CBC-SHA"),
];

/// The offered suite list for TLS 1.3.
pub const SUITES_13: &[Suite] = &[
    s!(0x1301, SuiteClass::ForwardSecret, "TLS_AES_128_GCM_SHA256"),
    s!(0x1302, SuiteClass::ForwardSecret, "TLS_AES_256_GCM_SHA384"),
    s!(
        0x1303,
        SuiteClass::ForwardSecret,
        "TLS_CHACHA20_POLY1305_SHA256"
    ),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// The registry copy: every code the table carries, with its
    /// IANA description (tls-parameters-4.csv), the name the report
    /// uses (the OpenSSL name when there is one) and its class.
    /// Transcribed once from the registry and the openssl cipher
    /// list; the test below pins the table against it in both
    /// directions.
    const IANA: &[(u16, &str, &str, SuiteClass)] = &[
        (
            0x1301,
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_128_GCM_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x1302,
            "TLS_AES_256_GCM_SHA384",
            "TLS_AES_256_GCM_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0x1303,
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_CHACHA20_POLY1305_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC02B,
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "ECDHE-ECDSA-AES128-GCM-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC02C,
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC023,
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
            "ECDHE-ECDSA-AES128-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC027,
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
            "ECDHE-RSA-AES128-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC02F,
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "ECDHE-RSA-AES128-GCM-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC030,
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "ECDHE-RSA-AES256-GCM-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC013,
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "ECDHE-RSA-AES128-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC014,
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            "ECDHE-RSA-AES256-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0xCCA9,
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "ECDHE-ECDSA-CHACHA20-POLY1305",
            SuiteClass::ForwardSecret,
        ),
        (
            0xCCA8,
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            "ECDHE-RSA-CHACHA20-POLY1305",
            SuiteClass::ForwardSecret,
        ),
        (
            0x0039,
            "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
            "DHE-RSA-AES256-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0x006B,
            "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
            "DHE-RSA-AES256-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x002F,
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            "AES128-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0035,
            "TLS_RSA_WITH_AES_256_CBC_SHA",
            "AES256-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x003C,
            "TLS_RSA_WITH_AES_128_CBC_SHA256",
            "AES128-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x003D,
            "TLS_RSA_WITH_AES_256_CBC_SHA256",
            "AES256-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x009C,
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            "AES128-GCM-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x009D,
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            "AES256-GCM-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0004,
            "TLS_RSA_WITH_RC4_128_MD5",
            "RC4-MD5",
            SuiteClass::Weak,
        ),
        (
            0x0005,
            "TLS_RSA_WITH_RC4_128_SHA",
            "RC4-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC005,
            "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
            "ECDH-ECDSA-AES256-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC011,
            "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
            "ECDHE-RSA-RC4-SHA",
            SuiteClass::Weak,
        ),
        (
            0x000A,
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            "DES-CBC3-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0016,
            "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
            "EDH-RSA-DES-CBC3-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC00C,
            "TLS_ECDH_RSA_WITH_RC4_128_SHA",
            "ECDH-RSA-RC4-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0002,
            "TLS_RSA_WITH_NULL_SHA",
            "NULL-SHA",
            SuiteClass::Weak,
        ),
        (
            0x003B,
            "TLS_RSA_WITH_NULL_SHA256",
            "NULL-SHA256",
            SuiteClass::Weak,
        ),
        (
            0x0003,
            "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
            "EXP-RC4-MD5",
            SuiteClass::Weak,
        ),
        (
            0x0006,
            "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
            "EXP-RC2-CBC-MD5",
            SuiteClass::Weak,
        ),
        (
            0x0008,
            "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
            "EXP-DES-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x000B,
            "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
            "EXP-DH-DSS-DES-CBC-SHA",
            SuiteClass::Weak,
        ),
    ];

    /// Every code->name (and class) pair matches the embedded
    /// registry copy, the copy covers the whole table, and no code
    /// is listed twice on either side: an edit of the table now
    /// fails until the pin is revisited against the registry.
    #[test]
    fn suite_table_matches_the_iana_registry() {
        let mut pinned = HashSet::new();
        for (code, _description, name, class) in IANA {
            assert!(pinned.insert(*code), "the pin lists 0x{code:04X} twice");
            let suite = lookup(*code).unwrap_or_else(|| panic!("0x{code:04X} has no table entry"));
            assert_eq!(
                suite.name, *name,
                "0x{code:04X} is pinned under the wrong name"
            );
            assert_eq!(
                suite.class, *class,
                "0x{code:04X} is pinned under the wrong class"
            );
        }
        let mut table = HashSet::new();
        // The TLS 1.3 codes ride in both lists on purpose
        // (SUITES_12 carries them for pre-1.3 offers), so the
        // duplicate check runs per list, not across them.
        for suite in SUITES_12.iter() {
            assert!(
                table.insert(suite.code),
                "SUITES_12 lists 0x{:04X} twice",
                suite.code
            );
        }
        let mut suites_13 = HashSet::new();
        for suite in SUITES_13.iter() {
            assert!(
                suites_13.insert(suite.code),
                "SUITES_13 lists 0x{:04X} twice",
                suite.code
            );
        }
        for suite in SUITES_12.iter().chain(SUITES_13.iter()) {
            assert!(
                pinned.contains(&suite.code),
                "0x{:04X} has no pin in the registry copy",
                suite.code
            );
        }
        assert_eq!(
            table.len(),
            pinned.len(),
            "the registry copy lists codes the table does not"
        );
    }
}
