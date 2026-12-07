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

/// The offered suite list for SSLv3 to TLS 1.2: the full set of
/// IANA-assigned TLS 1.2-and-earlier suite codes. A server that
/// accepts an old protocol with a suite outside the old
/// thirty-four-code classification list is still detected instead
/// of reading as "protocol not accepted" (section 7.2). The order:
///
/// - the TLS 1.3 codes, which ride in the same list field; a
///   pre-1.3 server ignores them;
/// - the classification set of section 7.1, the common suites a
///   real server accepts, so the first chunk of the offer looks
///   like an ordinary client;
/// - every remaining registry code, ascending.
///
/// The comment above each entry is its IANA description. Names:
/// the OpenSSL name when there is one, else the IANA description
/// (no OpenSSL release ever spoke the KRB5, GOST, SM4 or
/// draft-era suites). The offer itself is chunked by the
/// enumerator: 351 codes do not fit in one hello that old stacks
/// accept.
///
/// Absent on purpose: 0x0000 (RFC 5246 forbids negotiating it),
/// the signaling SCSVs 0x00FF and 0x5600 (they carry renegotiation
/// and fallback signals, not ciphers), and the TLS 1.3 codes past
/// 0x1303 (the TLS 1.3 offer is SUITES_13).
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
    // TLS_RSA_WITH_NULL_MD5
    s!(0x0001, SuiteClass::Weak, "NULL-MD5"),
    // TLS_RSA_WITH_IDEA_CBC_SHA
    s!(0x0007, SuiteClass::Weak, "IDEA-CBC-SHA"),
    // TLS_RSA_WITH_DES_CBC_SHA
    s!(0x0009, SuiteClass::Weak, "DES-CBC-SHA"),
    // TLS_DH_DSS_WITH_DES_CBC_SHA
    s!(0x000C, SuiteClass::Weak, "DH-DSS-DES-CBC-SHA"),
    // TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA
    s!(0x000D, SuiteClass::Weak, "DH-DSS-DES-CBC3-SHA"),
    // TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA
    s!(0x000E, SuiteClass::Weak, "EXP-DH-RSA-DES-CBC-SHA"),
    // TLS_DH_RSA_WITH_DES_CBC_SHA
    s!(0x000F, SuiteClass::Weak, "DH-RSA-DES-CBC-SHA"),
    // TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA
    s!(0x0010, SuiteClass::Weak, "DH-RSA-DES-CBC3-SHA"),
    // TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA
    s!(0x0011, SuiteClass::Weak, "EXP-EDH-DSS-DES-CBC-SHA"),
    // TLS_DHE_DSS_WITH_DES_CBC_SHA
    s!(0x0012, SuiteClass::Weak, "EDH-DSS-DES-CBC-SHA"),
    // TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA
    s!(0x0013, SuiteClass::Weak, "EDH-DSS-DES-CBC3-SHA"),
    // TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA
    s!(0x0014, SuiteClass::Weak, "EXP-EDH-RSA-DES-CBC-SHA"),
    // TLS_DHE_RSA_WITH_DES_CBC_SHA
    s!(0x0015, SuiteClass::Weak, "EDH-RSA-DES-CBC-SHA"),
    // TLS_DH_anon_EXPORT_WITH_RC4_40_MD5
    s!(0x0017, SuiteClass::Weak, "EXP-ADH-RC4-MD5"),
    // TLS_DH_anon_WITH_RC4_128_MD5
    s!(0x0018, SuiteClass::Weak, "ADH-RC4-MD5"),
    // TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA
    s!(0x0019, SuiteClass::Weak, "EXP-ADH-DES-CBC-SHA"),
    // TLS_DH_anon_WITH_DES_CBC_SHA
    s!(0x001A, SuiteClass::Weak, "ADH-DES-CBC-SHA"),
    // TLS_DH_anon_WITH_3DES_EDE_CBC_SHA
    s!(0x001B, SuiteClass::Weak, "ADH-DES-CBC3-SHA"),
    // TLS_KRB5_WITH_DES_CBC_SHA
    s!(0x001E, SuiteClass::Weak, "TLS_KRB5_WITH_DES_CBC_SHA"),
    // TLS_KRB5_WITH_3DES_EDE_CBC_SHA
    s!(0x001F, SuiteClass::Weak, "TLS_KRB5_WITH_3DES_EDE_CBC_SHA"),
    // TLS_KRB5_WITH_RC4_128_SHA
    s!(0x0020, SuiteClass::Weak, "TLS_KRB5_WITH_RC4_128_SHA"),
    // TLS_KRB5_WITH_IDEA_CBC_SHA
    s!(0x0021, SuiteClass::Weak, "TLS_KRB5_WITH_IDEA_CBC_SHA"),
    // TLS_KRB5_WITH_DES_CBC_MD5
    s!(0x0022, SuiteClass::Weak, "TLS_KRB5_WITH_DES_CBC_MD5"),
    // TLS_KRB5_WITH_3DES_EDE_CBC_MD5
    s!(0x0023, SuiteClass::Weak, "TLS_KRB5_WITH_3DES_EDE_CBC_MD5"),
    // TLS_KRB5_WITH_RC4_128_MD5
    s!(0x0024, SuiteClass::Weak, "TLS_KRB5_WITH_RC4_128_MD5"),
    // TLS_KRB5_WITH_IDEA_CBC_MD5
    s!(0x0025, SuiteClass::Weak, "TLS_KRB5_WITH_IDEA_CBC_MD5"),
    // TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA
    s!(
        0x0026,
        SuiteClass::Weak,
        "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA"
    ),
    // TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA
    s!(
        0x0027,
        SuiteClass::Weak,
        "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA"
    ),
    // TLS_KRB5_EXPORT_WITH_RC4_40_SHA
    s!(0x0028, SuiteClass::Weak, "TLS_KRB5_EXPORT_WITH_RC4_40_SHA"),
    // TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5
    s!(
        0x0029,
        SuiteClass::Weak,
        "TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5"
    ),
    // TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5
    s!(
        0x002A,
        SuiteClass::Weak,
        "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5"
    ),
    // TLS_KRB5_EXPORT_WITH_RC4_40_MD5
    s!(0x002B, SuiteClass::Weak, "TLS_KRB5_EXPORT_WITH_RC4_40_MD5"),
    // TLS_PSK_WITH_NULL_SHA
    s!(0x002C, SuiteClass::Weak, "PSK-NULL-SHA"),
    // TLS_DHE_PSK_WITH_NULL_SHA
    s!(0x002D, SuiteClass::Weak, "DHE-PSK-NULL-SHA"),
    // TLS_RSA_PSK_WITH_NULL_SHA
    s!(0x002E, SuiteClass::Weak, "RSA-PSK-NULL-SHA"),
    // TLS_DH_DSS_WITH_AES_128_CBC_SHA
    s!(0x0030, SuiteClass::NoForwardSecrecy, "DH-DSS-AES128-SHA"),
    // TLS_DH_RSA_WITH_AES_128_CBC_SHA
    s!(0x0031, SuiteClass::NoForwardSecrecy, "DH-RSA-AES128-SHA"),
    // TLS_DHE_DSS_WITH_AES_128_CBC_SHA
    s!(0x0032, SuiteClass::ForwardSecret, "DHE-DSS-AES128-SHA"),
    // TLS_DHE_RSA_WITH_AES_128_CBC_SHA
    s!(0x0033, SuiteClass::ForwardSecret, "DHE-RSA-AES128-SHA"),
    // TLS_DH_anon_WITH_AES_128_CBC_SHA
    s!(0x0034, SuiteClass::Weak, "ADH-AES128-SHA"),
    // TLS_DH_DSS_WITH_AES_256_CBC_SHA
    s!(0x0036, SuiteClass::NoForwardSecrecy, "DH-DSS-AES256-SHA"),
    // TLS_DH_RSA_WITH_AES_256_CBC_SHA
    s!(0x0037, SuiteClass::NoForwardSecrecy, "DH-RSA-AES256-SHA"),
    // TLS_DHE_DSS_WITH_AES_256_CBC_SHA
    s!(0x0038, SuiteClass::ForwardSecret, "DHE-DSS-AES256-SHA"),
    // TLS_DH_anon_WITH_AES_256_CBC_SHA
    s!(0x003A, SuiteClass::Weak, "ADH-AES256-SHA"),
    // TLS_DH_DSS_WITH_AES_128_CBC_SHA256
    s!(0x003E, SuiteClass::NoForwardSecrecy, "DH-DSS-AES128-SHA256"),
    // TLS_DH_RSA_WITH_AES_128_CBC_SHA256
    s!(0x003F, SuiteClass::NoForwardSecrecy, "DH-RSA-AES128-SHA256"),
    // TLS_DHE_DSS_WITH_AES_128_CBC_SHA256
    s!(0x0040, SuiteClass::ForwardSecret, "DHE-DSS-AES128-SHA256"),
    // TLS_RSA_WITH_CAMELLIA_128_CBC_SHA
    s!(0x0041, SuiteClass::NoForwardSecrecy, "CAMELLIA128-SHA"),
    // TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA
    s!(
        0x0042,
        SuiteClass::NoForwardSecrecy,
        "DH-DSS-CAMELLIA128-SHA"
    ),
    // TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA
    s!(
        0x0043,
        SuiteClass::NoForwardSecrecy,
        "DH-RSA-CAMELLIA128-SHA"
    ),
    // TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA
    s!(0x0044, SuiteClass::ForwardSecret, "DHE-DSS-CAMELLIA128-SHA"),
    // TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA
    s!(0x0045, SuiteClass::ForwardSecret, "DHE-RSA-CAMELLIA128-SHA"),
    // TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA
    s!(0x0046, SuiteClass::Weak, "ADH-CAMELLIA128-SHA"),
    // TLS_DHE_RSA_WITH_AES_128_CBC_SHA256
    s!(0x0067, SuiteClass::ForwardSecret, "DHE-RSA-AES128-SHA256"),
    // TLS_DH_DSS_WITH_AES_256_CBC_SHA256
    s!(0x0068, SuiteClass::NoForwardSecrecy, "DH-DSS-AES256-SHA256"),
    // TLS_DH_RSA_WITH_AES_256_CBC_SHA256
    s!(0x0069, SuiteClass::NoForwardSecrecy, "DH-RSA-AES256-SHA256"),
    // TLS_DHE_DSS_WITH_AES_256_CBC_SHA256
    s!(0x006A, SuiteClass::ForwardSecret, "DHE-DSS-AES256-SHA256"),
    // TLS_DH_anon_WITH_AES_128_CBC_SHA256
    s!(0x006C, SuiteClass::Weak, "ADH-AES128-SHA256"),
    // TLS_DH_anon_WITH_AES_256_CBC_SHA256
    s!(0x006D, SuiteClass::Weak, "ADH-AES256-SHA256"),
    // TLS_ASCONAEAD128_ASCONHASH256
    s!(
        0x006E,
        SuiteClass::NoForwardSecrecy,
        "TLS_ASCONAEAD128_ASCONHASH256"
    ),
    // TLS_ASCONAEAD128_SHA256
    s!(
        0x006F,
        SuiteClass::NoForwardSecrecy,
        "TLS_ASCONAEAD128_SHA256"
    ),
    // TLS_AES_128_GCM_ASCONHASH256
    s!(
        0x0070,
        SuiteClass::NoForwardSecrecy,
        "TLS_AES_128_GCM_ASCONHASH256"
    ),
    // TLS_AES_128_CCM_ASCONHASH256
    s!(
        0x0071,
        SuiteClass::NoForwardSecrecy,
        "TLS_AES_128_CCM_ASCONHASH256"
    ),
    // TLS_BELT_CHE256_BELT_HASH
    s!(
        0x0072,
        SuiteClass::NoForwardSecrecy,
        "TLS_BELT_CHE256_BELT_HASH"
    ),
    // TLS_BASH_PRG_AE2561_BASH256
    s!(
        0x0073,
        SuiteClass::NoForwardSecrecy,
        "TLS_BASH_PRG_AE2561_BASH256"
    ),
    // TLS_RSA_WITH_CAMELLIA_256_CBC_SHA
    s!(0x0084, SuiteClass::NoForwardSecrecy, "CAMELLIA256-SHA"),
    // TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA
    s!(
        0x0085,
        SuiteClass::NoForwardSecrecy,
        "DH-DSS-CAMELLIA256-SHA"
    ),
    // TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA
    s!(
        0x0086,
        SuiteClass::NoForwardSecrecy,
        "DH-RSA-CAMELLIA256-SHA"
    ),
    // TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA
    s!(0x0087, SuiteClass::ForwardSecret, "DHE-DSS-CAMELLIA256-SHA"),
    // TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA
    s!(0x0088, SuiteClass::ForwardSecret, "DHE-RSA-CAMELLIA256-SHA"),
    // TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA
    s!(0x0089, SuiteClass::Weak, "ADH-CAMELLIA256-SHA"),
    // TLS_PSK_WITH_RC4_128_SHA
    s!(0x008A, SuiteClass::Weak, "PSK-RC4-SHA"),
    // TLS_PSK_WITH_3DES_EDE_CBC_SHA
    s!(0x008B, SuiteClass::Weak, "PSK-3DES-EDE-CBC-SHA"),
    // TLS_PSK_WITH_AES_128_CBC_SHA
    s!(0x008C, SuiteClass::NoForwardSecrecy, "PSK-AES128-CBC-SHA"),
    // TLS_PSK_WITH_AES_256_CBC_SHA
    s!(0x008D, SuiteClass::NoForwardSecrecy, "PSK-AES256-CBC-SHA"),
    // TLS_DHE_PSK_WITH_RC4_128_SHA
    s!(0x008E, SuiteClass::Weak, "DHE-PSK-RC4-SHA"),
    // TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA
    s!(0x008F, SuiteClass::Weak, "DHE-PSK-3DES-EDE-CBC-SHA"),
    // TLS_DHE_PSK_WITH_AES_128_CBC_SHA
    s!(0x0090, SuiteClass::ForwardSecret, "DHE-PSK-AES128-CBC-SHA"),
    // TLS_DHE_PSK_WITH_AES_256_CBC_SHA
    s!(0x0091, SuiteClass::ForwardSecret, "DHE-PSK-AES256-CBC-SHA"),
    // TLS_RSA_PSK_WITH_RC4_128_SHA
    s!(0x0092, SuiteClass::Weak, "RSA-PSK-RC4-SHA"),
    // TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA
    s!(0x0093, SuiteClass::Weak, "RSA-PSK-3DES-EDE-CBC-SHA"),
    // TLS_RSA_PSK_WITH_AES_128_CBC_SHA
    s!(
        0x0094,
        SuiteClass::NoForwardSecrecy,
        "RSA-PSK-AES128-CBC-SHA"
    ),
    // TLS_RSA_PSK_WITH_AES_256_CBC_SHA
    s!(
        0x0095,
        SuiteClass::NoForwardSecrecy,
        "RSA-PSK-AES256-CBC-SHA"
    ),
    // TLS_RSA_WITH_SEED_CBC_SHA
    s!(0x0096, SuiteClass::NoForwardSecrecy, "SEED-SHA"),
    // TLS_DH_DSS_WITH_SEED_CBC_SHA
    s!(0x0097, SuiteClass::NoForwardSecrecy, "DH-DSS-SEED-SHA"),
    // TLS_DH_RSA_WITH_SEED_CBC_SHA
    s!(0x0098, SuiteClass::NoForwardSecrecy, "DH-RSA-SEED-SHA"),
    // TLS_DHE_DSS_WITH_SEED_CBC_SHA
    s!(0x0099, SuiteClass::ForwardSecret, "DHE-DSS-SEED-SHA"),
    // TLS_DHE_RSA_WITH_SEED_CBC_SHA
    s!(0x009A, SuiteClass::ForwardSecret, "DHE-RSA-SEED-SHA"),
    // TLS_DH_anon_WITH_SEED_CBC_SHA
    s!(0x009B, SuiteClass::Weak, "ADH-SEED-SHA"),
    // TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
    s!(
        0x009E,
        SuiteClass::ForwardSecret,
        "DHE-RSA-AES128-GCM-SHA256"
    ),
    // TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
    s!(
        0x009F,
        SuiteClass::ForwardSecret,
        "DHE-RSA-AES256-GCM-SHA384"
    ),
    // TLS_DH_RSA_WITH_AES_128_GCM_SHA256
    s!(
        0x00A0,
        SuiteClass::NoForwardSecrecy,
        "DH-RSA-AES128-GCM-SHA256"
    ),
    // TLS_DH_RSA_WITH_AES_256_GCM_SHA384
    s!(
        0x00A1,
        SuiteClass::NoForwardSecrecy,
        "DH-RSA-AES256-GCM-SHA384"
    ),
    // TLS_DHE_DSS_WITH_AES_128_GCM_SHA256
    s!(
        0x00A2,
        SuiteClass::ForwardSecret,
        "DHE-DSS-AES128-GCM-SHA256"
    ),
    // TLS_DHE_DSS_WITH_AES_256_GCM_SHA384
    s!(
        0x00A3,
        SuiteClass::ForwardSecret,
        "DHE-DSS-AES256-GCM-SHA384"
    ),
    // TLS_DH_DSS_WITH_AES_128_GCM_SHA256
    s!(
        0x00A4,
        SuiteClass::NoForwardSecrecy,
        "DH-DSS-AES128-GCM-SHA256"
    ),
    // TLS_DH_DSS_WITH_AES_256_GCM_SHA384
    s!(
        0x00A5,
        SuiteClass::NoForwardSecrecy,
        "DH-DSS-AES256-GCM-SHA384"
    ),
    // TLS_DH_anon_WITH_AES_128_GCM_SHA256
    s!(0x00A6, SuiteClass::Weak, "ADH-AES128-GCM-SHA256"),
    // TLS_DH_anon_WITH_AES_256_GCM_SHA384
    s!(0x00A7, SuiteClass::Weak, "ADH-AES256-GCM-SHA384"),
    // TLS_PSK_WITH_AES_128_GCM_SHA256
    s!(
        0x00A8,
        SuiteClass::NoForwardSecrecy,
        "PSK-AES128-GCM-SHA256"
    ),
    // TLS_PSK_WITH_AES_256_GCM_SHA384
    s!(
        0x00A9,
        SuiteClass::NoForwardSecrecy,
        "PSK-AES256-GCM-SHA384"
    ),
    // TLS_DHE_PSK_WITH_AES_128_GCM_SHA256
    s!(
        0x00AA,
        SuiteClass::ForwardSecret,
        "DHE-PSK-AES128-GCM-SHA256"
    ),
    // TLS_DHE_PSK_WITH_AES_256_GCM_SHA384
    s!(
        0x00AB,
        SuiteClass::ForwardSecret,
        "DHE-PSK-AES256-GCM-SHA384"
    ),
    // TLS_RSA_PSK_WITH_AES_128_GCM_SHA256
    s!(
        0x00AC,
        SuiteClass::NoForwardSecrecy,
        "RSA-PSK-AES128-GCM-SHA256"
    ),
    // TLS_RSA_PSK_WITH_AES_256_GCM_SHA384
    s!(
        0x00AD,
        SuiteClass::NoForwardSecrecy,
        "RSA-PSK-AES256-GCM-SHA384"
    ),
    // TLS_PSK_WITH_AES_128_CBC_SHA256
    s!(
        0x00AE,
        SuiteClass::NoForwardSecrecy,
        "PSK-AES128-CBC-SHA256"
    ),
    // TLS_PSK_WITH_AES_256_CBC_SHA384
    s!(
        0x00AF,
        SuiteClass::NoForwardSecrecy,
        "PSK-AES256-CBC-SHA384"
    ),
    // TLS_PSK_WITH_NULL_SHA256
    s!(0x00B0, SuiteClass::Weak, "PSK-NULL-SHA256"),
    // TLS_PSK_WITH_NULL_SHA384
    s!(0x00B1, SuiteClass::Weak, "PSK-NULL-SHA384"),
    // TLS_DHE_PSK_WITH_AES_128_CBC_SHA256
    s!(
        0x00B2,
        SuiteClass::ForwardSecret,
        "DHE-PSK-AES128-CBC-SHA256"
    ),
    // TLS_DHE_PSK_WITH_AES_256_CBC_SHA384
    s!(
        0x00B3,
        SuiteClass::ForwardSecret,
        "DHE-PSK-AES256-CBC-SHA384"
    ),
    // TLS_DHE_PSK_WITH_NULL_SHA256
    s!(0x00B4, SuiteClass::Weak, "DHE-PSK-NULL-SHA256"),
    // TLS_DHE_PSK_WITH_NULL_SHA384
    s!(0x00B5, SuiteClass::Weak, "DHE-PSK-NULL-SHA384"),
    // TLS_RSA_PSK_WITH_AES_128_CBC_SHA256
    s!(
        0x00B6,
        SuiteClass::NoForwardSecrecy,
        "RSA-PSK-AES128-CBC-SHA256"
    ),
    // TLS_RSA_PSK_WITH_AES_256_CBC_SHA384
    s!(
        0x00B7,
        SuiteClass::NoForwardSecrecy,
        "RSA-PSK-AES256-CBC-SHA384"
    ),
    // TLS_RSA_PSK_WITH_NULL_SHA256
    s!(0x00B8, SuiteClass::Weak, "RSA-PSK-NULL-SHA256"),
    // TLS_RSA_PSK_WITH_NULL_SHA384
    s!(0x00B9, SuiteClass::Weak, "RSA-PSK-NULL-SHA384"),
    // TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256
    s!(0x00BA, SuiteClass::NoForwardSecrecy, "CAMELLIA128-SHA256"),
    // TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256
    s!(
        0x00BB,
        SuiteClass::NoForwardSecrecy,
        "DH-DSS-CAMELLIA128-SHA256"
    ),
    // TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256
    s!(
        0x00BC,
        SuiteClass::NoForwardSecrecy,
        "DH-RSA-CAMELLIA128-SHA256"
    ),
    // TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256
    s!(
        0x00BD,
        SuiteClass::ForwardSecret,
        "DHE-DSS-CAMELLIA128-SHA256"
    ),
    // TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256
    s!(
        0x00BE,
        SuiteClass::ForwardSecret,
        "DHE-RSA-CAMELLIA128-SHA256"
    ),
    // TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256
    s!(0x00BF, SuiteClass::Weak, "ADH-CAMELLIA128-SHA256"),
    // TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256
    s!(0x00C0, SuiteClass::NoForwardSecrecy, "CAMELLIA256-SHA256"),
    // TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256
    s!(
        0x00C1,
        SuiteClass::NoForwardSecrecy,
        "DH-DSS-CAMELLIA256-SHA256"
    ),
    // TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256
    s!(
        0x00C2,
        SuiteClass::NoForwardSecrecy,
        "DH-RSA-CAMELLIA256-SHA256"
    ),
    // TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256
    s!(
        0x00C3,
        SuiteClass::ForwardSecret,
        "DHE-DSS-CAMELLIA256-SHA256"
    ),
    // TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256
    s!(
        0x00C4,
        SuiteClass::ForwardSecret,
        "DHE-RSA-CAMELLIA256-SHA256"
    ),
    // TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256
    s!(0x00C5, SuiteClass::Weak, "ADH-CAMELLIA256-SHA256"),
    // TLS_SM4_GCM_SM3
    s!(0x00C6, SuiteClass::NoForwardSecrecy, "TLS_SM4_GCM_SM3"),
    // TLS_SM4_CCM_SM3
    s!(0x00C7, SuiteClass::NoForwardSecrecy, "TLS_SM4_CCM_SM3"),
    // TLS_ECDH_ECDSA_WITH_NULL_SHA
    s!(0xC001, SuiteClass::Weak, "ECDH-ECDSA-NULL-SHA"),
    // TLS_ECDH_ECDSA_WITH_RC4_128_SHA
    s!(0xC002, SuiteClass::Weak, "ECDH-ECDSA-RC4-SHA"),
    // TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA
    s!(0xC003, SuiteClass::Weak, "ECDH-ECDSA-DES-CBC3-SHA"),
    // TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA
    s!(
        0xC004,
        SuiteClass::NoForwardSecrecy,
        "ECDH-ECDSA-AES128-SHA"
    ),
    // TLS_ECDHE_ECDSA_WITH_NULL_SHA
    s!(0xC006, SuiteClass::Weak, "ECDHE-ECDSA-NULL-SHA"),
    // TLS_ECDHE_ECDSA_WITH_RC4_128_SHA
    s!(0xC007, SuiteClass::Weak, "ECDHE-ECDSA-RC4-SHA"),
    // TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA
    s!(0xC008, SuiteClass::Weak, "ECDHE-ECDSA-DES-CBC3-SHA"),
    // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
    s!(0xC009, SuiteClass::ForwardSecret, "ECDHE-ECDSA-AES128-SHA"),
    // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
    s!(0xC00A, SuiteClass::ForwardSecret, "ECDHE-ECDSA-AES256-SHA"),
    // TLS_ECDH_RSA_WITH_NULL_SHA
    s!(0xC00B, SuiteClass::Weak, "ECDH-RSA-NULL-SHA"),
    // TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA
    s!(0xC00D, SuiteClass::Weak, "ECDH-RSA-DES-CBC3-SHA"),
    // TLS_ECDH_RSA_WITH_AES_128_CBC_SHA
    s!(0xC00E, SuiteClass::NoForwardSecrecy, "ECDH-RSA-AES128-SHA"),
    // TLS_ECDH_RSA_WITH_AES_256_CBC_SHA
    s!(0xC00F, SuiteClass::NoForwardSecrecy, "ECDH-RSA-AES256-SHA"),
    // TLS_ECDHE_RSA_WITH_NULL_SHA
    s!(0xC010, SuiteClass::Weak, "ECDHE-RSA-NULL-SHA"),
    // TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
    s!(0xC012, SuiteClass::Weak, "ECDHE-RSA-DES-CBC3-SHA"),
    // TLS_ECDH_anon_WITH_NULL_SHA
    s!(0xC015, SuiteClass::Weak, "AECDH-NULL-SHA"),
    // TLS_ECDH_anon_WITH_RC4_128_SHA
    s!(0xC016, SuiteClass::Weak, "AECDH-RC4-SHA"),
    // TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA
    s!(0xC017, SuiteClass::Weak, "AECDH-DES-CBC3-SHA"),
    // TLS_ECDH_anon_WITH_AES_128_CBC_SHA
    s!(0xC018, SuiteClass::Weak, "AECDH-AES128-SHA"),
    // TLS_ECDH_anon_WITH_AES_256_CBC_SHA
    s!(0xC019, SuiteClass::Weak, "AECDH-AES256-SHA"),
    // TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA
    s!(
        0xC01A,
        SuiteClass::Weak,
        "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA"
    ),
    // TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA
    s!(
        0xC01B,
        SuiteClass::Weak,
        "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA"
    ),
    // TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA
    s!(
        0xC01C,
        SuiteClass::Weak,
        "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA"
    ),
    // TLS_SRP_SHA_WITH_AES_128_CBC_SHA
    s!(0xC01D, SuiteClass::ForwardSecret, "SRP-AES-128-CBC-SHA"),
    // TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA
    s!(0xC01E, SuiteClass::ForwardSecret, "SRP-RSA-AES-128-CBC-SHA"),
    // TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA
    s!(0xC01F, SuiteClass::ForwardSecret, "SRP-DSS-AES-128-CBC-SHA"),
    // TLS_SRP_SHA_WITH_AES_256_CBC_SHA
    s!(0xC020, SuiteClass::ForwardSecret, "SRP-AES-256-CBC-SHA"),
    // TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA
    s!(0xC021, SuiteClass::ForwardSecret, "SRP-RSA-AES-256-CBC-SHA"),
    // TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA
    s!(0xC022, SuiteClass::ForwardSecret, "SRP-DSS-AES-256-CBC-SHA"),
    // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
    s!(
        0xC024,
        SuiteClass::ForwardSecret,
        "ECDHE-ECDSA-AES256-SHA384"
    ),
    // TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256
    s!(
        0xC025,
        SuiteClass::NoForwardSecrecy,
        "ECDH-ECDSA-AES128-SHA256"
    ),
    // TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384
    s!(
        0xC026,
        SuiteClass::NoForwardSecrecy,
        "ECDH-ECDSA-AES256-SHA384"
    ),
    // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
    s!(0xC028, SuiteClass::ForwardSecret, "ECDHE-RSA-AES256-SHA384"),
    // TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256
    s!(
        0xC029,
        SuiteClass::NoForwardSecrecy,
        "ECDH-RSA-AES128-SHA256"
    ),
    // TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384
    s!(
        0xC02A,
        SuiteClass::NoForwardSecrecy,
        "ECDH-RSA-AES256-SHA384"
    ),
    // TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256
    s!(
        0xC02D,
        SuiteClass::NoForwardSecrecy,
        "ECDH-ECDSA-AES128-GCM-SHA256"
    ),
    // TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384
    s!(
        0xC02E,
        SuiteClass::NoForwardSecrecy,
        "ECDH-ECDSA-AES256-GCM-SHA384"
    ),
    // TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256
    s!(
        0xC031,
        SuiteClass::NoForwardSecrecy,
        "ECDH-RSA-AES128-GCM-SHA256"
    ),
    // TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384
    s!(
        0xC032,
        SuiteClass::NoForwardSecrecy,
        "ECDH-RSA-AES256-GCM-SHA384"
    ),
    // TLS_ECDHE_PSK_WITH_RC4_128_SHA
    s!(0xC033, SuiteClass::Weak, "ECDHE-PSK-RC4-SHA"),
    // TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA
    s!(0xC034, SuiteClass::Weak, "ECDHE-PSK-3DES-EDE-CBC-SHA"),
    // TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA
    s!(
        0xC035,
        SuiteClass::ForwardSecret,
        "ECDHE-PSK-AES128-CBC-SHA"
    ),
    // TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA
    s!(
        0xC036,
        SuiteClass::ForwardSecret,
        "ECDHE-PSK-AES256-CBC-SHA"
    ),
    // TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256
    s!(
        0xC037,
        SuiteClass::ForwardSecret,
        "ECDHE-PSK-AES128-CBC-SHA256"
    ),
    // TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384
    s!(
        0xC038,
        SuiteClass::ForwardSecret,
        "ECDHE-PSK-AES256-CBC-SHA384"
    ),
    // TLS_ECDHE_PSK_WITH_NULL_SHA
    s!(0xC039, SuiteClass::Weak, "ECDHE-PSK-NULL-SHA"),
    // TLS_ECDHE_PSK_WITH_NULL_SHA256
    s!(0xC03A, SuiteClass::Weak, "ECDHE-PSK-NULL-SHA256"),
    // TLS_ECDHE_PSK_WITH_NULL_SHA384
    s!(0xC03B, SuiteClass::Weak, "ECDHE-PSK-NULL-SHA384"),
    // TLS_RSA_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC03C,
        SuiteClass::NoForwardSecrecy,
        "TLS_RSA_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_RSA_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC03D,
        SuiteClass::NoForwardSecrecy,
        "TLS_RSA_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC03E,
        SuiteClass::NoForwardSecrecy,
        "TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC03F,
        SuiteClass::NoForwardSecrecy,
        "TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC040,
        SuiteClass::NoForwardSecrecy,
        "TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC041,
        SuiteClass::NoForwardSecrecy,
        "TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC042,
        SuiteClass::ForwardSecret,
        "TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC043,
        SuiteClass::ForwardSecret,
        "TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC044,
        SuiteClass::ForwardSecret,
        "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC045,
        SuiteClass::ForwardSecret,
        "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_DH_anon_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC046,
        SuiteClass::Weak,
        "TLS_DH_anon_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_DH_anon_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC047,
        SuiteClass::Weak,
        "TLS_DH_anon_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC048,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC049,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC04A,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC04B,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC04C,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC04D,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC04E,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC04F,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_RSA_WITH_ARIA_128_GCM_SHA256
    s!(0xC050, SuiteClass::NoForwardSecrecy, "ARIA128-GCM-SHA256"),
    // TLS_RSA_WITH_ARIA_256_GCM_SHA384
    s!(0xC051, SuiteClass::NoForwardSecrecy, "ARIA256-GCM-SHA384"),
    // TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256
    s!(
        0xC052,
        SuiteClass::ForwardSecret,
        "DHE-RSA-ARIA128-GCM-SHA256"
    ),
    // TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384
    s!(
        0xC053,
        SuiteClass::ForwardSecret,
        "DHE-RSA-ARIA256-GCM-SHA384"
    ),
    // TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256
    s!(
        0xC054,
        SuiteClass::NoForwardSecrecy,
        "TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256"
    ),
    // TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384
    s!(
        0xC055,
        SuiteClass::NoForwardSecrecy,
        "TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384"
    ),
    // TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256
    s!(
        0xC056,
        SuiteClass::ForwardSecret,
        "DHE-DSS-ARIA128-GCM-SHA256"
    ),
    // TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384
    s!(
        0xC057,
        SuiteClass::ForwardSecret,
        "DHE-DSS-ARIA256-GCM-SHA384"
    ),
    // TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256
    s!(
        0xC058,
        SuiteClass::NoForwardSecrecy,
        "TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256"
    ),
    // TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384
    s!(
        0xC059,
        SuiteClass::NoForwardSecrecy,
        "TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384"
    ),
    // TLS_DH_anon_WITH_ARIA_128_GCM_SHA256
    s!(
        0xC05A,
        SuiteClass::Weak,
        "TLS_DH_anon_WITH_ARIA_128_GCM_SHA256"
    ),
    // TLS_DH_anon_WITH_ARIA_256_GCM_SHA384
    s!(
        0xC05B,
        SuiteClass::Weak,
        "TLS_DH_anon_WITH_ARIA_256_GCM_SHA384"
    ),
    // TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256
    s!(
        0xC05C,
        SuiteClass::ForwardSecret,
        "ECDHE-ECDSA-ARIA128-GCM-SHA256"
    ),
    // TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384
    s!(
        0xC05D,
        SuiteClass::ForwardSecret,
        "ECDHE-ECDSA-ARIA256-GCM-SHA384"
    ),
    // TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256
    s!(
        0xC05E,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256"
    ),
    // TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384
    s!(
        0xC05F,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384"
    ),
    // TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256
    s!(
        0xC060,
        SuiteClass::ForwardSecret,
        "ECDHE-ARIA128-GCM-SHA256"
    ),
    // TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384
    s!(
        0xC061,
        SuiteClass::ForwardSecret,
        "ECDHE-ARIA256-GCM-SHA384"
    ),
    // TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256
    s!(
        0xC062,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256"
    ),
    // TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384
    s!(
        0xC063,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384"
    ),
    // TLS_PSK_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC064,
        SuiteClass::NoForwardSecrecy,
        "TLS_PSK_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_PSK_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC065,
        SuiteClass::NoForwardSecrecy,
        "TLS_PSK_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC066,
        SuiteClass::ForwardSecret,
        "TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC067,
        SuiteClass::ForwardSecret,
        "TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC068,
        SuiteClass::NoForwardSecrecy,
        "TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC069,
        SuiteClass::NoForwardSecrecy,
        "TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_PSK_WITH_ARIA_128_GCM_SHA256
    s!(
        0xC06A,
        SuiteClass::NoForwardSecrecy,
        "PSK-ARIA128-GCM-SHA256"
    ),
    // TLS_PSK_WITH_ARIA_256_GCM_SHA384
    s!(
        0xC06B,
        SuiteClass::NoForwardSecrecy,
        "PSK-ARIA256-GCM-SHA384"
    ),
    // TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256
    s!(
        0xC06C,
        SuiteClass::ForwardSecret,
        "DHE-PSK-ARIA128-GCM-SHA256"
    ),
    // TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384
    s!(
        0xC06D,
        SuiteClass::ForwardSecret,
        "DHE-PSK-ARIA256-GCM-SHA384"
    ),
    // TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256
    s!(
        0xC06E,
        SuiteClass::NoForwardSecrecy,
        "RSA-PSK-ARIA128-GCM-SHA256"
    ),
    // TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384
    s!(
        0xC06F,
        SuiteClass::NoForwardSecrecy,
        "RSA-PSK-ARIA256-GCM-SHA384"
    ),
    // TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256
    s!(
        0xC070,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256"
    ),
    // TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384
    s!(
        0xC071,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384"
    ),
    // TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256
    s!(
        0xC072,
        SuiteClass::ForwardSecret,
        "ECDHE-ECDSA-CAMELLIA128-SHA256"
    ),
    // TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384
    s!(
        0xC073,
        SuiteClass::ForwardSecret,
        "ECDHE-ECDSA-CAMELLIA256-SHA384"
    ),
    // TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256
    s!(
        0xC074,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256"
    ),
    // TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384
    s!(
        0xC075,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384"
    ),
    // TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256
    s!(
        0xC076,
        SuiteClass::ForwardSecret,
        "ECDHE-RSA-CAMELLIA128-SHA256"
    ),
    // TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384
    s!(
        0xC077,
        SuiteClass::ForwardSecret,
        "ECDHE-RSA-CAMELLIA256-SHA384"
    ),
    // TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256
    s!(
        0xC078,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256"
    ),
    // TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384
    s!(
        0xC079,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384"
    ),
    // TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC07A,
        SuiteClass::NoForwardSecrecy,
        "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC07B,
        SuiteClass::NoForwardSecrecy,
        "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC07C,
        SuiteClass::ForwardSecret,
        "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC07D,
        SuiteClass::ForwardSecret,
        "TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC07E,
        SuiteClass::NoForwardSecrecy,
        "TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC07F,
        SuiteClass::NoForwardSecrecy,
        "TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC080,
        SuiteClass::ForwardSecret,
        "TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC081,
        SuiteClass::ForwardSecret,
        "TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC082,
        SuiteClass::NoForwardSecrecy,
        "TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC083,
        SuiteClass::NoForwardSecrecy,
        "TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC084,
        SuiteClass::Weak,
        "TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC085,
        SuiteClass::Weak,
        "TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC086,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC087,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC088,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC089,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC08A,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC08B,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC08C,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC08D,
        SuiteClass::NoForwardSecrecy,
        "TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC08E,
        SuiteClass::NoForwardSecrecy,
        "TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC08F,
        SuiteClass::NoForwardSecrecy,
        "TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC090,
        SuiteClass::ForwardSecret,
        "TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC091,
        SuiteClass::ForwardSecret,
        "TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256
    s!(
        0xC092,
        SuiteClass::NoForwardSecrecy,
        "TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256"
    ),
    // TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384
    s!(
        0xC093,
        SuiteClass::NoForwardSecrecy,
        "TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384"
    ),
    // TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256
    s!(
        0xC094,
        SuiteClass::NoForwardSecrecy,
        "PSK-CAMELLIA128-SHA256"
    ),
    // TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384
    s!(
        0xC095,
        SuiteClass::NoForwardSecrecy,
        "PSK-CAMELLIA256-SHA384"
    ),
    // TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256
    s!(
        0xC096,
        SuiteClass::ForwardSecret,
        "DHE-PSK-CAMELLIA128-SHA256"
    ),
    // TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384
    s!(
        0xC097,
        SuiteClass::ForwardSecret,
        "DHE-PSK-CAMELLIA256-SHA384"
    ),
    // TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256
    s!(
        0xC098,
        SuiteClass::NoForwardSecrecy,
        "RSA-PSK-CAMELLIA128-SHA256"
    ),
    // TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384
    s!(
        0xC099,
        SuiteClass::NoForwardSecrecy,
        "RSA-PSK-CAMELLIA256-SHA384"
    ),
    // TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256
    s!(
        0xC09A,
        SuiteClass::ForwardSecret,
        "ECDHE-PSK-CAMELLIA128-SHA256"
    ),
    // TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384
    s!(
        0xC09B,
        SuiteClass::ForwardSecret,
        "ECDHE-PSK-CAMELLIA256-SHA384"
    ),
    // TLS_RSA_WITH_AES_128_CCM
    s!(0xC09C, SuiteClass::NoForwardSecrecy, "AES128-CCM"),
    // TLS_RSA_WITH_AES_256_CCM
    s!(0xC09D, SuiteClass::NoForwardSecrecy, "AES256-CCM"),
    // TLS_DHE_RSA_WITH_AES_128_CCM
    s!(0xC09E, SuiteClass::ForwardSecret, "DHE-RSA-AES128-CCM"),
    // TLS_DHE_RSA_WITH_AES_256_CCM
    s!(0xC09F, SuiteClass::ForwardSecret, "DHE-RSA-AES256-CCM"),
    // TLS_RSA_WITH_AES_128_CCM_8
    s!(0xC0A0, SuiteClass::NoForwardSecrecy, "AES128-CCM8"),
    // TLS_RSA_WITH_AES_256_CCM_8
    s!(0xC0A1, SuiteClass::NoForwardSecrecy, "AES256-CCM8"),
    // TLS_DHE_RSA_WITH_AES_128_CCM_8
    s!(0xC0A2, SuiteClass::ForwardSecret, "DHE-RSA-AES128-CCM8"),
    // TLS_DHE_RSA_WITH_AES_256_CCM_8
    s!(0xC0A3, SuiteClass::ForwardSecret, "DHE-RSA-AES256-CCM8"),
    // TLS_PSK_WITH_AES_128_CCM
    s!(0xC0A4, SuiteClass::NoForwardSecrecy, "PSK-AES128-CCM"),
    // TLS_PSK_WITH_AES_256_CCM
    s!(0xC0A5, SuiteClass::NoForwardSecrecy, "PSK-AES256-CCM"),
    // TLS_DHE_PSK_WITH_AES_128_CCM
    s!(0xC0A6, SuiteClass::ForwardSecret, "DHE-PSK-AES128-CCM"),
    // TLS_DHE_PSK_WITH_AES_256_CCM
    s!(0xC0A7, SuiteClass::ForwardSecret, "DHE-PSK-AES256-CCM"),
    // TLS_PSK_WITH_AES_128_CCM_8
    s!(0xC0A8, SuiteClass::NoForwardSecrecy, "PSK-AES128-CCM8"),
    // TLS_PSK_WITH_AES_256_CCM_8
    s!(0xC0A9, SuiteClass::NoForwardSecrecy, "PSK-AES256-CCM8"),
    // TLS_PSK_DHE_WITH_AES_128_CCM_8
    s!(0xC0AA, SuiteClass::ForwardSecret, "DHE-PSK-AES128-CCM8"),
    // TLS_PSK_DHE_WITH_AES_256_CCM_8
    s!(0xC0AB, SuiteClass::ForwardSecret, "DHE-PSK-AES256-CCM8"),
    // TLS_ECDHE_ECDSA_WITH_AES_128_CCM
    s!(0xC0AC, SuiteClass::ForwardSecret, "ECDHE-ECDSA-AES128-CCM"),
    // TLS_ECDHE_ECDSA_WITH_AES_256_CCM
    s!(0xC0AD, SuiteClass::ForwardSecret, "ECDHE-ECDSA-AES256-CCM"),
    // TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8
    s!(0xC0AE, SuiteClass::ForwardSecret, "ECDHE-ECDSA-AES128-CCM8"),
    // TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8
    s!(0xC0AF, SuiteClass::ForwardSecret, "ECDHE-ECDSA-AES256-CCM8"),
    // TLS_ECCPWD_WITH_AES_128_GCM_SHA256
    s!(
        0xC0B0,
        SuiteClass::ForwardSecret,
        "TLS_ECCPWD_WITH_AES_128_GCM_SHA256"
    ),
    // TLS_ECCPWD_WITH_AES_256_GCM_SHA384
    s!(
        0xC0B1,
        SuiteClass::ForwardSecret,
        "TLS_ECCPWD_WITH_AES_256_GCM_SHA384"
    ),
    // TLS_ECCPWD_WITH_AES_128_CCM_SHA256
    s!(
        0xC0B2,
        SuiteClass::ForwardSecret,
        "TLS_ECCPWD_WITH_AES_128_CCM_SHA256"
    ),
    // TLS_ECCPWD_WITH_AES_256_CCM_SHA384
    s!(
        0xC0B3,
        SuiteClass::ForwardSecret,
        "TLS_ECCPWD_WITH_AES_256_CCM_SHA384"
    ),
    // TLS_SHA256_SHA256
    s!(0xC0B4, SuiteClass::Weak, "TLS_SHA256_SHA256"),
    // TLS_SHA384_SHA384
    s!(0xC0B5, SuiteClass::Weak, "TLS_SHA384_SHA384"),
    // TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC
    s!(
        0xC100,
        SuiteClass::NoForwardSecrecy,
        "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC"
    ),
    // TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC
    s!(
        0xC101,
        SuiteClass::NoForwardSecrecy,
        "TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC"
    ),
    // TLS_GOSTR341112_256_WITH_28147_CNT_IMIT
    s!(
        0xC102,
        SuiteClass::Weak,
        "TLS_GOSTR341112_256_WITH_28147_CNT_IMIT"
    ),
    // TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L
    s!(
        0xC103,
        SuiteClass::NoForwardSecrecy,
        "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L"
    ),
    // TLS_GOSTR341112_256_WITH_MAGMA_MGM_L
    s!(
        0xC104,
        SuiteClass::NoForwardSecrecy,
        "TLS_GOSTR341112_256_WITH_MAGMA_MGM_L"
    ),
    // TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S
    s!(
        0xC105,
        SuiteClass::NoForwardSecrecy,
        "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S"
    ),
    // TLS_GOSTR341112_256_WITH_MAGMA_MGM_S
    s!(
        0xC106,
        SuiteClass::NoForwardSecrecy,
        "TLS_GOSTR341112_256_WITH_MAGMA_MGM_S"
    ),
    // TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    s!(
        0xCCAA,
        SuiteClass::ForwardSecret,
        "DHE-RSA-CHACHA20-POLY1305"
    ),
    // TLS_PSK_WITH_CHACHA20_POLY1305_SHA256
    s!(
        0xCCAB,
        SuiteClass::NoForwardSecrecy,
        "PSK-CHACHA20-POLY1305"
    ),
    // TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256
    s!(
        0xCCAC,
        SuiteClass::ForwardSecret,
        "ECDHE-PSK-CHACHA20-POLY1305"
    ),
    // TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256
    s!(
        0xCCAD,
        SuiteClass::ForwardSecret,
        "DHE-PSK-CHACHA20-POLY1305"
    ),
    // TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256
    s!(
        0xCCAE,
        SuiteClass::NoForwardSecrecy,
        "RSA-PSK-CHACHA20-POLY1305"
    ),
    // TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256
    s!(
        0xD001,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256"
    ),
    // TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384
    s!(
        0xD002,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384"
    ),
    // TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256
    s!(
        0xD003,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256"
    ),
    // TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256
    s!(
        0xD005,
        SuiteClass::ForwardSecret,
        "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256"
    ),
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
        (
            0x0001,
            "TLS_RSA_WITH_NULL_MD5",
            "NULL-MD5",
            SuiteClass::Weak,
        ),
        (
            0x0007,
            "TLS_RSA_WITH_IDEA_CBC_SHA",
            "IDEA-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0009,
            "TLS_RSA_WITH_DES_CBC_SHA",
            "DES-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x000C,
            "TLS_DH_DSS_WITH_DES_CBC_SHA",
            "DH-DSS-DES-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x000D,
            "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA",
            "DH-DSS-DES-CBC3-SHA",
            SuiteClass::Weak,
        ),
        (
            0x000E,
            "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA",
            "EXP-DH-RSA-DES-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x000F,
            "TLS_DH_RSA_WITH_DES_CBC_SHA",
            "DH-RSA-DES-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0010,
            "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA",
            "DH-RSA-DES-CBC3-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0011,
            "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
            "EXP-EDH-DSS-DES-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0012,
            "TLS_DHE_DSS_WITH_DES_CBC_SHA",
            "EDH-DSS-DES-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0013,
            "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
            "EDH-DSS-DES-CBC3-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0014,
            "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
            "EXP-EDH-RSA-DES-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0015,
            "TLS_DHE_RSA_WITH_DES_CBC_SHA",
            "EDH-RSA-DES-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0017,
            "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
            "EXP-ADH-RC4-MD5",
            SuiteClass::Weak,
        ),
        (
            0x0018,
            "TLS_DH_anon_WITH_RC4_128_MD5",
            "ADH-RC4-MD5",
            SuiteClass::Weak,
        ),
        (
            0x0019,
            "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
            "EXP-ADH-DES-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x001A,
            "TLS_DH_anon_WITH_DES_CBC_SHA",
            "ADH-DES-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x001B,
            "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
            "ADH-DES-CBC3-SHA",
            SuiteClass::Weak,
        ),
        (
            0x001E,
            "TLS_KRB5_WITH_DES_CBC_SHA",
            "TLS_KRB5_WITH_DES_CBC_SHA",
            SuiteClass::Weak,
        ),
        (
            0x001F,
            "TLS_KRB5_WITH_3DES_EDE_CBC_SHA",
            "TLS_KRB5_WITH_3DES_EDE_CBC_SHA",
            SuiteClass::Weak,
        ),
        (
            0x0020,
            "TLS_KRB5_WITH_RC4_128_SHA",
            "TLS_KRB5_WITH_RC4_128_SHA",
            SuiteClass::Weak,
        ),
        (
            0x0021,
            "TLS_KRB5_WITH_IDEA_CBC_SHA",
            "TLS_KRB5_WITH_IDEA_CBC_SHA",
            SuiteClass::Weak,
        ),
        (
            0x0022,
            "TLS_KRB5_WITH_DES_CBC_MD5",
            "TLS_KRB5_WITH_DES_CBC_MD5",
            SuiteClass::Weak,
        ),
        (
            0x0023,
            "TLS_KRB5_WITH_3DES_EDE_CBC_MD5",
            "TLS_KRB5_WITH_3DES_EDE_CBC_MD5",
            SuiteClass::Weak,
        ),
        (
            0x0024,
            "TLS_KRB5_WITH_RC4_128_MD5",
            "TLS_KRB5_WITH_RC4_128_MD5",
            SuiteClass::Weak,
        ),
        (
            0x0025,
            "TLS_KRB5_WITH_IDEA_CBC_MD5",
            "TLS_KRB5_WITH_IDEA_CBC_MD5",
            SuiteClass::Weak,
        ),
        (
            0x0026,
            "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA",
            "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA",
            SuiteClass::Weak,
        ),
        (
            0x0027,
            "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA",
            "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA",
            SuiteClass::Weak,
        ),
        (
            0x0028,
            "TLS_KRB5_EXPORT_WITH_RC4_40_SHA",
            "TLS_KRB5_EXPORT_WITH_RC4_40_SHA",
            SuiteClass::Weak,
        ),
        (
            0x0029,
            "TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5",
            "TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5",
            SuiteClass::Weak,
        ),
        (
            0x002A,
            "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5",
            "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5",
            SuiteClass::Weak,
        ),
        (
            0x002B,
            "TLS_KRB5_EXPORT_WITH_RC4_40_MD5",
            "TLS_KRB5_EXPORT_WITH_RC4_40_MD5",
            SuiteClass::Weak,
        ),
        (
            0x002C,
            "TLS_PSK_WITH_NULL_SHA",
            "PSK-NULL-SHA",
            SuiteClass::Weak,
        ),
        (
            0x002D,
            "TLS_DHE_PSK_WITH_NULL_SHA",
            "DHE-PSK-NULL-SHA",
            SuiteClass::Weak,
        ),
        (
            0x002E,
            "TLS_RSA_PSK_WITH_NULL_SHA",
            "RSA-PSK-NULL-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0030,
            "TLS_DH_DSS_WITH_AES_128_CBC_SHA",
            "DH-DSS-AES128-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0031,
            "TLS_DH_RSA_WITH_AES_128_CBC_SHA",
            "DH-RSA-AES128-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0032,
            "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
            "DHE-DSS-AES128-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0x0033,
            "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
            "DHE-RSA-AES128-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0x0034,
            "TLS_DH_anon_WITH_AES_128_CBC_SHA",
            "ADH-AES128-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0036,
            "TLS_DH_DSS_WITH_AES_256_CBC_SHA",
            "DH-DSS-AES256-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0037,
            "TLS_DH_RSA_WITH_AES_256_CBC_SHA",
            "DH-RSA-AES256-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0038,
            "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
            "DHE-DSS-AES256-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0x003A,
            "TLS_DH_anon_WITH_AES_256_CBC_SHA",
            "ADH-AES256-SHA",
            SuiteClass::Weak,
        ),
        (
            0x003E,
            "TLS_DH_DSS_WITH_AES_128_CBC_SHA256",
            "DH-DSS-AES128-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x003F,
            "TLS_DH_RSA_WITH_AES_128_CBC_SHA256",
            "DH-RSA-AES128-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0040,
            "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256",
            "DHE-DSS-AES128-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x0041,
            "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
            "CAMELLIA128-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0042,
            "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA",
            "DH-DSS-CAMELLIA128-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0043,
            "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA",
            "DH-RSA-CAMELLIA128-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0044,
            "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA",
            "DHE-DSS-CAMELLIA128-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0x0045,
            "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
            "DHE-RSA-CAMELLIA128-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0x0046,
            "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA",
            "ADH-CAMELLIA128-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0067,
            "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
            "DHE-RSA-AES128-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x0068,
            "TLS_DH_DSS_WITH_AES_256_CBC_SHA256",
            "DH-DSS-AES256-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0069,
            "TLS_DH_RSA_WITH_AES_256_CBC_SHA256",
            "DH-RSA-AES256-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x006A,
            "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
            "DHE-DSS-AES256-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x006C,
            "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
            "ADH-AES128-SHA256",
            SuiteClass::Weak,
        ),
        (
            0x006D,
            "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
            "ADH-AES256-SHA256",
            SuiteClass::Weak,
        ),
        (
            0x006E,
            "TLS_ASCONAEAD128_ASCONHASH256",
            "TLS_ASCONAEAD128_ASCONHASH256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x006F,
            "TLS_ASCONAEAD128_SHA256",
            "TLS_ASCONAEAD128_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0070,
            "TLS_AES_128_GCM_ASCONHASH256",
            "TLS_AES_128_GCM_ASCONHASH256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0071,
            "TLS_AES_128_CCM_ASCONHASH256",
            "TLS_AES_128_CCM_ASCONHASH256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0072,
            "TLS_BELT_CHE256_BELT_HASH",
            "TLS_BELT_CHE256_BELT_HASH",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0073,
            "TLS_BASH_PRG_AE2561_BASH256",
            "TLS_BASH_PRG_AE2561_BASH256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0084,
            "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
            "CAMELLIA256-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0085,
            "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA",
            "DH-DSS-CAMELLIA256-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0086,
            "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA",
            "DH-RSA-CAMELLIA256-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0087,
            "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA",
            "DHE-DSS-CAMELLIA256-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0x0088,
            "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
            "DHE-RSA-CAMELLIA256-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0x0089,
            "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA",
            "ADH-CAMELLIA256-SHA",
            SuiteClass::Weak,
        ),
        (
            0x008A,
            "TLS_PSK_WITH_RC4_128_SHA",
            "PSK-RC4-SHA",
            SuiteClass::Weak,
        ),
        (
            0x008B,
            "TLS_PSK_WITH_3DES_EDE_CBC_SHA",
            "PSK-3DES-EDE-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x008C,
            "TLS_PSK_WITH_AES_128_CBC_SHA",
            "PSK-AES128-CBC-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x008D,
            "TLS_PSK_WITH_AES_256_CBC_SHA",
            "PSK-AES256-CBC-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x008E,
            "TLS_DHE_PSK_WITH_RC4_128_SHA",
            "DHE-PSK-RC4-SHA",
            SuiteClass::Weak,
        ),
        (
            0x008F,
            "TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA",
            "DHE-PSK-3DES-EDE-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0090,
            "TLS_DHE_PSK_WITH_AES_128_CBC_SHA",
            "DHE-PSK-AES128-CBC-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0x0091,
            "TLS_DHE_PSK_WITH_AES_256_CBC_SHA",
            "DHE-PSK-AES256-CBC-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0x0092,
            "TLS_RSA_PSK_WITH_RC4_128_SHA",
            "RSA-PSK-RC4-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0093,
            "TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA",
            "RSA-PSK-3DES-EDE-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0x0094,
            "TLS_RSA_PSK_WITH_AES_128_CBC_SHA",
            "RSA-PSK-AES128-CBC-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0095,
            "TLS_RSA_PSK_WITH_AES_256_CBC_SHA",
            "RSA-PSK-AES256-CBC-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0096,
            "TLS_RSA_WITH_SEED_CBC_SHA",
            "SEED-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0097,
            "TLS_DH_DSS_WITH_SEED_CBC_SHA",
            "DH-DSS-SEED-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0098,
            "TLS_DH_RSA_WITH_SEED_CBC_SHA",
            "DH-RSA-SEED-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x0099,
            "TLS_DHE_DSS_WITH_SEED_CBC_SHA",
            "DHE-DSS-SEED-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0x009A,
            "TLS_DHE_RSA_WITH_SEED_CBC_SHA",
            "DHE-RSA-SEED-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0x009B,
            "TLS_DH_anon_WITH_SEED_CBC_SHA",
            "ADH-SEED-SHA",
            SuiteClass::Weak,
        ),
        (
            0x009E,
            "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            "DHE-RSA-AES128-GCM-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x009F,
            "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            "DHE-RSA-AES256-GCM-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0x00A0,
            "TLS_DH_RSA_WITH_AES_128_GCM_SHA256",
            "DH-RSA-AES128-GCM-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00A1,
            "TLS_DH_RSA_WITH_AES_256_GCM_SHA384",
            "DH-RSA-AES256-GCM-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00A2,
            "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
            "DHE-DSS-AES128-GCM-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x00A3,
            "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
            "DHE-DSS-AES256-GCM-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0x00A4,
            "TLS_DH_DSS_WITH_AES_128_GCM_SHA256",
            "DH-DSS-AES128-GCM-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00A5,
            "TLS_DH_DSS_WITH_AES_256_GCM_SHA384",
            "DH-DSS-AES256-GCM-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00A6,
            "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
            "ADH-AES128-GCM-SHA256",
            SuiteClass::Weak,
        ),
        (
            0x00A7,
            "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
            "ADH-AES256-GCM-SHA384",
            SuiteClass::Weak,
        ),
        (
            0x00A8,
            "TLS_PSK_WITH_AES_128_GCM_SHA256",
            "PSK-AES128-GCM-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00A9,
            "TLS_PSK_WITH_AES_256_GCM_SHA384",
            "PSK-AES256-GCM-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00AA,
            "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256",
            "DHE-PSK-AES128-GCM-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x00AB,
            "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384",
            "DHE-PSK-AES256-GCM-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0x00AC,
            "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256",
            "RSA-PSK-AES128-GCM-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00AD,
            "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384",
            "RSA-PSK-AES256-GCM-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00AE,
            "TLS_PSK_WITH_AES_128_CBC_SHA256",
            "PSK-AES128-CBC-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00AF,
            "TLS_PSK_WITH_AES_256_CBC_SHA384",
            "PSK-AES256-CBC-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00B0,
            "TLS_PSK_WITH_NULL_SHA256",
            "PSK-NULL-SHA256",
            SuiteClass::Weak,
        ),
        (
            0x00B1,
            "TLS_PSK_WITH_NULL_SHA384",
            "PSK-NULL-SHA384",
            SuiteClass::Weak,
        ),
        (
            0x00B2,
            "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256",
            "DHE-PSK-AES128-CBC-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x00B3,
            "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384",
            "DHE-PSK-AES256-CBC-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0x00B4,
            "TLS_DHE_PSK_WITH_NULL_SHA256",
            "DHE-PSK-NULL-SHA256",
            SuiteClass::Weak,
        ),
        (
            0x00B5,
            "TLS_DHE_PSK_WITH_NULL_SHA384",
            "DHE-PSK-NULL-SHA384",
            SuiteClass::Weak,
        ),
        (
            0x00B6,
            "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256",
            "RSA-PSK-AES128-CBC-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00B7,
            "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384",
            "RSA-PSK-AES256-CBC-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00B8,
            "TLS_RSA_PSK_WITH_NULL_SHA256",
            "RSA-PSK-NULL-SHA256",
            SuiteClass::Weak,
        ),
        (
            0x00B9,
            "TLS_RSA_PSK_WITH_NULL_SHA384",
            "RSA-PSK-NULL-SHA384",
            SuiteClass::Weak,
        ),
        (
            0x00BA,
            "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256",
            "CAMELLIA128-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00BB,
            "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256",
            "DH-DSS-CAMELLIA128-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00BC,
            "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256",
            "DH-RSA-CAMELLIA128-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00BD,
            "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256",
            "DHE-DSS-CAMELLIA128-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x00BE,
            "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
            "DHE-RSA-CAMELLIA128-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x00BF,
            "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256",
            "ADH-CAMELLIA128-SHA256",
            SuiteClass::Weak,
        ),
        (
            0x00C0,
            "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256",
            "CAMELLIA256-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00C1,
            "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256",
            "DH-DSS-CAMELLIA256-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00C2,
            "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256",
            "DH-RSA-CAMELLIA256-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00C3,
            "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256",
            "DHE-DSS-CAMELLIA256-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x00C4,
            "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256",
            "DHE-RSA-CAMELLIA256-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0x00C5,
            "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256",
            "ADH-CAMELLIA256-SHA256",
            SuiteClass::Weak,
        ),
        (
            0x00C6,
            "TLS_SM4_GCM_SM3",
            "TLS_SM4_GCM_SM3",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0x00C7,
            "TLS_SM4_CCM_SM3",
            "TLS_SM4_CCM_SM3",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC001,
            "TLS_ECDH_ECDSA_WITH_NULL_SHA",
            "ECDH-ECDSA-NULL-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC002,
            "TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
            "ECDH-ECDSA-RC4-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC003,
            "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
            "ECDH-ECDSA-DES-CBC3-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC004,
            "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
            "ECDH-ECDSA-AES128-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC006,
            "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
            "ECDHE-ECDSA-NULL-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC007,
            "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
            "ECDHE-ECDSA-RC4-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC008,
            "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
            "ECDHE-ECDSA-DES-CBC3-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC009,
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
            "ECDHE-ECDSA-AES128-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC00A,
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
            "ECDHE-ECDSA-AES256-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC00B,
            "TLS_ECDH_RSA_WITH_NULL_SHA",
            "ECDH-RSA-NULL-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC00D,
            "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
            "ECDH-RSA-DES-CBC3-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC00E,
            "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
            "ECDH-RSA-AES128-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC00F,
            "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
            "ECDH-RSA-AES256-SHA",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC010,
            "TLS_ECDHE_RSA_WITH_NULL_SHA",
            "ECDHE-RSA-NULL-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC012,
            "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
            "ECDHE-RSA-DES-CBC3-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC015,
            "TLS_ECDH_anon_WITH_NULL_SHA",
            "AECDH-NULL-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC016,
            "TLS_ECDH_anon_WITH_RC4_128_SHA",
            "AECDH-RC4-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC017,
            "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
            "AECDH-DES-CBC3-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC018,
            "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
            "AECDH-AES128-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC019,
            "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
            "AECDH-AES256-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC01A,
            "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA",
            "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA",
            SuiteClass::Weak,
        ),
        (
            0xC01B,
            "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA",
            "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA",
            SuiteClass::Weak,
        ),
        (
            0xC01C,
            "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA",
            "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA",
            SuiteClass::Weak,
        ),
        (
            0xC01D,
            "TLS_SRP_SHA_WITH_AES_128_CBC_SHA",
            "SRP-AES-128-CBC-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC01E,
            "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA",
            "SRP-RSA-AES-128-CBC-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC01F,
            "TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA",
            "SRP-DSS-AES-128-CBC-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC020,
            "TLS_SRP_SHA_WITH_AES_256_CBC_SHA",
            "SRP-AES-256-CBC-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC021,
            "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA",
            "SRP-RSA-AES-256-CBC-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC022,
            "TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA",
            "SRP-DSS-AES-256-CBC-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC024,
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
            "ECDHE-ECDSA-AES256-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC025,
            "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
            "ECDH-ECDSA-AES128-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC026,
            "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
            "ECDH-ECDSA-AES256-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC028,
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
            "ECDHE-RSA-AES256-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC029,
            "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256",
            "ECDH-RSA-AES128-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC02A,
            "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
            "ECDH-RSA-AES256-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC02D,
            "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
            "ECDH-ECDSA-AES128-GCM-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC02E,
            "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
            "ECDH-ECDSA-AES256-GCM-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC031,
            "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
            "ECDH-RSA-AES128-GCM-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC032,
            "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
            "ECDH-RSA-AES256-GCM-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC033,
            "TLS_ECDHE_PSK_WITH_RC4_128_SHA",
            "ECDHE-PSK-RC4-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC034,
            "TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA",
            "ECDHE-PSK-3DES-EDE-CBC-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC035,
            "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA",
            "ECDHE-PSK-AES128-CBC-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC036,
            "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA",
            "ECDHE-PSK-AES256-CBC-SHA",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC037,
            "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256",
            "ECDHE-PSK-AES128-CBC-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC038,
            "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
            "ECDHE-PSK-AES256-CBC-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC039,
            "TLS_ECDHE_PSK_WITH_NULL_SHA",
            "ECDHE-PSK-NULL-SHA",
            SuiteClass::Weak,
        ),
        (
            0xC03A,
            "TLS_ECDHE_PSK_WITH_NULL_SHA256",
            "ECDHE-PSK-NULL-SHA256",
            SuiteClass::Weak,
        ),
        (
            0xC03B,
            "TLS_ECDHE_PSK_WITH_NULL_SHA384",
            "ECDHE-PSK-NULL-SHA384",
            SuiteClass::Weak,
        ),
        (
            0xC03C,
            "TLS_RSA_WITH_ARIA_128_CBC_SHA256",
            "TLS_RSA_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC03D,
            "TLS_RSA_WITH_ARIA_256_CBC_SHA384",
            "TLS_RSA_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC03E,
            "TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256",
            "TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC03F,
            "TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384",
            "TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC040,
            "TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256",
            "TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC041,
            "TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384",
            "TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC042,
            "TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256",
            "TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC043,
            "TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384",
            "TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC044,
            "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256",
            "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC045,
            "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384",
            "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC046,
            "TLS_DH_anon_WITH_ARIA_128_CBC_SHA256",
            "TLS_DH_anon_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::Weak,
        ),
        (
            0xC047,
            "TLS_DH_anon_WITH_ARIA_256_CBC_SHA384",
            "TLS_DH_anon_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::Weak,
        ),
        (
            0xC048,
            "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",
            "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC049,
            "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384",
            "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC04A,
            "TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256",
            "TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC04B,
            "TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384",
            "TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC04C,
            "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",
            "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC04D,
            "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384",
            "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC04E,
            "TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256",
            "TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC04F,
            "TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384",
            "TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC050,
            "TLS_RSA_WITH_ARIA_128_GCM_SHA256",
            "ARIA128-GCM-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC051,
            "TLS_RSA_WITH_ARIA_256_GCM_SHA384",
            "ARIA256-GCM-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC052,
            "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256",
            "DHE-RSA-ARIA128-GCM-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC053,
            "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384",
            "DHE-RSA-ARIA256-GCM-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC054,
            "TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256",
            "TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC055,
            "TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384",
            "TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC056,
            "TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256",
            "DHE-DSS-ARIA128-GCM-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC057,
            "TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384",
            "DHE-DSS-ARIA256-GCM-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC058,
            "TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256",
            "TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC059,
            "TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384",
            "TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC05A,
            "TLS_DH_anon_WITH_ARIA_128_GCM_SHA256",
            "TLS_DH_anon_WITH_ARIA_128_GCM_SHA256",
            SuiteClass::Weak,
        ),
        (
            0xC05B,
            "TLS_DH_anon_WITH_ARIA_256_GCM_SHA384",
            "TLS_DH_anon_WITH_ARIA_256_GCM_SHA384",
            SuiteClass::Weak,
        ),
        (
            0xC05C,
            "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
            "ECDHE-ECDSA-ARIA128-GCM-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC05D,
            "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",
            "ECDHE-ECDSA-ARIA256-GCM-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC05E,
            "TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256",
            "TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC05F,
            "TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384",
            "TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC060,
            "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
            "ECDHE-ARIA128-GCM-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC061,
            "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
            "ECDHE-ARIA256-GCM-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC062,
            "TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256",
            "TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC063,
            "TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384",
            "TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC064,
            "TLS_PSK_WITH_ARIA_128_CBC_SHA256",
            "TLS_PSK_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC065,
            "TLS_PSK_WITH_ARIA_256_CBC_SHA384",
            "TLS_PSK_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC066,
            "TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256",
            "TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC067,
            "TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384",
            "TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC068,
            "TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256",
            "TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC069,
            "TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384",
            "TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC06A,
            "TLS_PSK_WITH_ARIA_128_GCM_SHA256",
            "PSK-ARIA128-GCM-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC06B,
            "TLS_PSK_WITH_ARIA_256_GCM_SHA384",
            "PSK-ARIA256-GCM-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC06C,
            "TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256",
            "DHE-PSK-ARIA128-GCM-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC06D,
            "TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384",
            "DHE-PSK-ARIA256-GCM-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC06E,
            "TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256",
            "RSA-PSK-ARIA128-GCM-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC06F,
            "TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384",
            "RSA-PSK-ARIA256-GCM-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC070,
            "TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256",
            "TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC071,
            "TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384",
            "TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC072,
            "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
            "ECDHE-ECDSA-CAMELLIA128-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC073,
            "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
            "ECDHE-ECDSA-CAMELLIA256-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC074,
            "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
            "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC075,
            "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
            "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC076,
            "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
            "ECDHE-RSA-CAMELLIA128-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC077,
            "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
            "ECDHE-RSA-CAMELLIA256-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC078,
            "TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256",
            "TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC079,
            "TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384",
            "TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC07A,
            "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC07B,
            "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC07C,
            "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC07D,
            "TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC07E,
            "TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC07F,
            "TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC080,
            "TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC081,
            "TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC082,
            "TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC083,
            "TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC084,
            "TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::Weak,
        ),
        (
            0xC085,
            "TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::Weak,
        ),
        (
            0xC086,
            "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC087,
            "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC088,
            "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC089,
            "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC08A,
            "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC08B,
            "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC08C,
            "TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC08D,
            "TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC08E,
            "TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC08F,
            "TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC090,
            "TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC091,
            "TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC092,
            "TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256",
            "TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC093,
            "TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384",
            "TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC094,
            "TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256",
            "PSK-CAMELLIA128-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC095,
            "TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384",
            "PSK-CAMELLIA256-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC096,
            "TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
            "DHE-PSK-CAMELLIA128-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC097,
            "TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
            "DHE-PSK-CAMELLIA256-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC098,
            "TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256",
            "RSA-PSK-CAMELLIA128-SHA256",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC099,
            "TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384",
            "RSA-PSK-CAMELLIA256-SHA384",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC09A,
            "TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
            "ECDHE-PSK-CAMELLIA128-SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC09B,
            "TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
            "ECDHE-PSK-CAMELLIA256-SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC09C,
            "TLS_RSA_WITH_AES_128_CCM",
            "AES128-CCM",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC09D,
            "TLS_RSA_WITH_AES_256_CCM",
            "AES256-CCM",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC09E,
            "TLS_DHE_RSA_WITH_AES_128_CCM",
            "DHE-RSA-AES128-CCM",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC09F,
            "TLS_DHE_RSA_WITH_AES_256_CCM",
            "DHE-RSA-AES256-CCM",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0A0,
            "TLS_RSA_WITH_AES_128_CCM_8",
            "AES128-CCM8",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC0A1,
            "TLS_RSA_WITH_AES_256_CCM_8",
            "AES256-CCM8",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC0A2,
            "TLS_DHE_RSA_WITH_AES_128_CCM_8",
            "DHE-RSA-AES128-CCM8",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0A3,
            "TLS_DHE_RSA_WITH_AES_256_CCM_8",
            "DHE-RSA-AES256-CCM8",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0A4,
            "TLS_PSK_WITH_AES_128_CCM",
            "PSK-AES128-CCM",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC0A5,
            "TLS_PSK_WITH_AES_256_CCM",
            "PSK-AES256-CCM",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC0A6,
            "TLS_DHE_PSK_WITH_AES_128_CCM",
            "DHE-PSK-AES128-CCM",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0A7,
            "TLS_DHE_PSK_WITH_AES_256_CCM",
            "DHE-PSK-AES256-CCM",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0A8,
            "TLS_PSK_WITH_AES_128_CCM_8",
            "PSK-AES128-CCM8",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC0A9,
            "TLS_PSK_WITH_AES_256_CCM_8",
            "PSK-AES256-CCM8",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC0AA,
            "TLS_PSK_DHE_WITH_AES_128_CCM_8",
            "DHE-PSK-AES128-CCM8",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0AB,
            "TLS_PSK_DHE_WITH_AES_256_CCM_8",
            "DHE-PSK-AES256-CCM8",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0AC,
            "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
            "ECDHE-ECDSA-AES128-CCM",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0AD,
            "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
            "ECDHE-ECDSA-AES256-CCM",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0AE,
            "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
            "ECDHE-ECDSA-AES128-CCM8",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0AF,
            "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
            "ECDHE-ECDSA-AES256-CCM8",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0B0,
            "TLS_ECCPWD_WITH_AES_128_GCM_SHA256",
            "TLS_ECCPWD_WITH_AES_128_GCM_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0B1,
            "TLS_ECCPWD_WITH_AES_256_GCM_SHA384",
            "TLS_ECCPWD_WITH_AES_256_GCM_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0B2,
            "TLS_ECCPWD_WITH_AES_128_CCM_SHA256",
            "TLS_ECCPWD_WITH_AES_128_CCM_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0B3,
            "TLS_ECCPWD_WITH_AES_256_CCM_SHA384",
            "TLS_ECCPWD_WITH_AES_256_CCM_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xC0B4,
            "TLS_SHA256_SHA256",
            "TLS_SHA256_SHA256",
            SuiteClass::Weak,
        ),
        (
            0xC0B5,
            "TLS_SHA384_SHA384",
            "TLS_SHA384_SHA384",
            SuiteClass::Weak,
        ),
        (
            0xC100,
            "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC",
            "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC101,
            "TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC",
            "TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC102,
            "TLS_GOSTR341112_256_WITH_28147_CNT_IMIT",
            "TLS_GOSTR341112_256_WITH_28147_CNT_IMIT",
            SuiteClass::Weak,
        ),
        (
            0xC103,
            "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L",
            "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC104,
            "TLS_GOSTR341112_256_WITH_MAGMA_MGM_L",
            "TLS_GOSTR341112_256_WITH_MAGMA_MGM_L",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC105,
            "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S",
            "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xC106,
            "TLS_GOSTR341112_256_WITH_MAGMA_MGM_S",
            "TLS_GOSTR341112_256_WITH_MAGMA_MGM_S",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xCCAA,
            "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            "DHE-RSA-CHACHA20-POLY1305",
            SuiteClass::ForwardSecret,
        ),
        (
            0xCCAB,
            "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
            "PSK-CHACHA20-POLY1305",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xCCAC,
            "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
            "ECDHE-PSK-CHACHA20-POLY1305",
            SuiteClass::ForwardSecret,
        ),
        (
            0xCCAD,
            "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
            "DHE-PSK-CHACHA20-POLY1305",
            SuiteClass::ForwardSecret,
        ),
        (
            0xCCAE,
            "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256",
            "RSA-PSK-CHACHA20-POLY1305",
            SuiteClass::NoForwardSecrecy,
        ),
        (
            0xD001,
            "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xD002,
            "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384",
            SuiteClass::ForwardSecret,
        ),
        (
            0xD003,
            "TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256",
            "TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256",
            SuiteClass::ForwardSecret,
        ),
        (
            0xD005,
            "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256",
            "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256",
            SuiteClass::ForwardSecret,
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
