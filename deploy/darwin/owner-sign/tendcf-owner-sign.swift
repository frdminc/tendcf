// tendcf-owner-sign — one-shot macOS Touch ID / Secure Enclave Ed25519 owner signer
// Implements map §12 Ruling A Branch A1 (N2, N3, N6, E4, E5, E10, H1, H2) for Schema v11.
// License: GPL-3.0-or-later (see repository LICENSE).
//
// Scope of this build (see deploy/darwin/owner-sign/README.md for the full contract):
//   * `sign` signs per-change approval records with either consent mode.
//   * `sign-governance` signs governance records with a delegated key.
//   * `check-transaction` is a read-only, key-less, TTY-less dry run that validates ANY record kind this helper
//     understands (per-change, standing-enrollment active/revoked, safeguard-policy-update) and prints exactly what
//     would be shown and signed. It never signs.
//   * `standing-application` is refused permanently; the helper never signs as an AI covered-signer.

import CoreGraphics
import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

private let kBlobFormatVersion: Int64 = 2
private let kBlobPurpose = "tendcf-v11-owner-ed25519-se-wrap"
private let kMaxInputBytes = 16 * 1024 * 1024 // 16 MiB hard cap
private let kMaxJsonDepth = 64
private let kMaxSafeInt: Int64 = 9_007_199_254_740_991 // 2^53 - 1 (RFC 8785)
private let kSafeguardUpdateMaxBytes = 16384
private let kSafeguardPolicyMaxBytes = 4096
private let kPlaceholderSignature = "ed25519-sig:" + String(repeating: "0", count: 128)

// MARK: - Signal-safe secret buffer wiping

// One fixed, mlock'ed buffer holds the 32-byte Ed25519 seed for the whole life of the secret. Every signal handler
// wipes THIS buffer (never a pointer into a Swift array/Data that the runtime may have moved or freed).
private let kSecretBufLen = 64
private let gSecretBuf: UnsafeMutableRawPointer = {
    let p = UnsafeMutableRawPointer.allocate(byteCount: kSecretBufLen, alignment: 16)
    memset(p, 0, kSecretBufLen)
    _ = mlock(p, kSecretBufLen) // best effort; never fatal
    return p
}()

private func wipeSecretBuf() {
    _ = memset_s(gSecretBuf, kSecretBufLen, 0, kSecretBufLen)
}

private func wipeBytes(_ ptr: UnsafeMutableRawPointer?, _ len: Int) {
    guard let p = ptr, len > 0 else { return }
    _ = memset_s(p, len, 0, len)
}

private func wipeSecretsAndExit(_ sig: Int32) {
    _ = memset_s(gSecretBuf, kSecretBufLen, 0, kSecretBufLen)
    _exit(128 + sig)
}

// Signals that would otherwise terminate (or, for SIGTSTP, suspend) the process while the seed is in memory.
private let kFatalSignals: [Int32] = [
    SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGPIPE, SIGABRT, SIGILL, SIGTRAP, SIGFPE, SIGBUS, SIGSEGV,
]

private func installHardeningGuards() throws {
    _ = gSecretBuf // force one-time allocation BEFORE any handler can run
    var rl = rlimit(rlim_cur: 0, rlim_max: 0)
    if setrlimit(RLIMIT_CORE, &rl) != 0 {
        throw SignerError.hardening("failed to disable core dumps (RLIMIT_CORE=0)")
    }
    for key in ProcessInfo.processInfo.environment.keys {
        if key.hasPrefix("DYLD_") {
            throw SignerError.hardening("refused: DYLD_* environment variable present (\(key))")
        }
    }
    for sig in kFatalSignals {
        signal(sig, wipeSecretsAndExit)
    }
    signal(SIGTSTP, SIG_IGN) // a stopped process would sit with the seed in memory
}

// MARK: - Errors

private enum SignerError: Error, CustomStringConvertible {
    case usage(String)
    case hardening(String)
    case json(String)
    case policy(String)
    case crypto(String)
    case tty(String)
    case io(String)

    var exitCode: Int32 {
        switch self {
        case .usage: return 2
        case .hardening: return 3
        case .json: return 4
        case .policy: return 5
        case .tty: return 6
        case .crypto: return 7
        case .io: return 8
        }
    }

    var description: String {
        switch self {
        case .usage(let m): return "USAGE: \(m)"
        case .hardening(let m): return "HARDENING: \(m)"
        case .json(let m): return "JSON: \(m)"
        case .policy(let m): return "REFUSED: \(m)"
        case .tty(let m): return "TTY: \(m)"
        case .crypto(let m): return "CRYPTO: \(m)"
        case .io(let m): return "IO: \(m)"
        }
    }
}

// MARK: - Hex & key / hash validation

private func hexEncode(_ data: Data) -> String {
    let digits = Array("0123456789abcdef".utf8)
    var out = [UInt8]()
    out.reserveCapacity(data.count * 2)
    for b in data {
        out.append(digits[Int(b >> 4)])
        out.append(digits[Int(b & 0x0f)])
    }
    return String(decoding: out, as: UTF8.self)
}

private func isLowerHex(_ s: String, length: Int) -> Bool {
    guard s.utf8.count == length else { return false }
    for b in s.utf8 {
        let ok = (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x66)
        if !ok { return false }
    }
    return true
}

private func validateEd25519KeyId(_ s: String, label: String) throws -> String {
    guard s.hasPrefix("ed25519:") else {
        throw SignerError.policy("\(label) must start with 'ed25519:'")
    }
    let hexPart = String(s.dropFirst("ed25519:".count))
    guard isLowerHex(hexPart, length: 64) else {
        throw SignerError.policy("\(label) must be 'ed25519:<64 lowercase hex>'")
    }
    return s
}

/// Schema v11 approval records carry hashes as `sha256:<64 lowercase hex>` (approval_enforce.SHA256_RE).
private func validateSha256Prefixed(_ s: String, label: String) throws -> String {
    guard s.hasPrefix("sha256:"), isLowerHex(String(s.dropFirst("sha256:".count)), length: 64) else {
        throw SignerError.policy("\(label) must be 'sha256:<64 lowercase hex>'")
    }
    return s
}

private func sha256Digits(_ prefixed: String) -> String {
    return String(prefixed.dropFirst("sha256:".count))
}

private func validateNonce(_ s: String, label: String = "nonce") throws -> String {
    let bytes = Array(s.utf8)
    guard bytes.count >= 22 && bytes.count <= 128 else {
        throw SignerError.policy("\(label) length must be 22..128 bytes")
    }
    for b in bytes {
        guard b >= 0x21 && b <= 0x7e else {
            throw SignerError.policy("\(label) must contain printable ASCII [!-~] only")
        }
    }
    return s
}

private func isHostId(_ s: String) -> Bool {
    // tools/v11_contract.PILOT_HOST_ID_RE / tendcf_validate.HOST_ID_RE: ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z
    let b = Array(s.utf8)
    guard b.count >= 1 && b.count <= 128 else { return false }
    func alnum(_ c: UInt8) -> Bool {
        return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)
    }
    guard alnum(b[0]) else { return false }
    for c in b.dropFirst() {
        if !(alnum(c) || c == 0x2e || c == 0x5f || c == 0x2d) { return false }
    }
    return true
}

private func isGrantId(_ s: String) -> Bool {
    // approval_enforce.GRANT_ID_RE: ^[a-z0-9][a-z0-9-]{0,62}\Z
    let b = Array(s.utf8)
    guard b.count >= 1 && b.count <= 63 else { return false }
    func lowerAlnum(_ c: UInt8) -> Bool { return (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x7a) }
    guard lowerAlnum(b[0]) else { return false }
    for c in b.dropFirst() where !(lowerAlnum(c) || c == 0x2d) { return false }
    return true
}

/// Strict `YYYY-MM-DDTHH:MM:SSZ` with real calendar validation (approval_enforce.parse_utc_timestamp; year >= 1).
private func isStrictUtcTimestamp(_ s: String) -> Bool {
    let b = Array(s.utf8)
    guard b.count == 20 else { return false }
    let digitPositions = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
    for i in digitPositions where !(b[i] >= 0x30 && b[i] <= 0x39) { return false }
    guard b[4] == 0x2d, b[7] == 0x2d, b[10] == 0x54, b[13] == 0x3a, b[16] == 0x3a, b[19] == 0x5a else { return false }
    func num(_ a: Int, _ n: Int) -> Int {
        var v = 0
        for i in a..<(a + n) { v = v * 10 + Int(b[i] - 0x30) }
        return v
    }
    let y = num(0, 4), mo = num(5, 2), d = num(8, 2), h = num(11, 2), mi = num(14, 2), se = num(17, 2)
    guard y >= 1, mo >= 1, mo <= 12, d >= 1, h <= 23, mi <= 59, se <= 59 else { return false }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
    let dim = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return d <= dim[mo - 1]
}

private func sha256Hex(_ data: Data) -> String {
    let digest = SHA256.hash(data: data)
    return hexEncode(Data(digest))
}

// MARK: - Unicode 14.0 safe repertoire + NFC (parity-tested against tools/v11_contract.py)

// BEGIN GENERATED: unicode14-safe-ranges (parity-tested against tools/v11_contract.py UNICODE_14_SAFE_RANGES)
private let kUnicode14SafeRangesFlat: [UInt32] = [
    0x20, 0x7E, 0xA1, 0xAC, 0xAE, 0x34E, 0x350, 0x377, 0x37A, 0x37F, 0x384, 0x38A,
    0x38C, 0x38C, 0x38E, 0x3A1, 0x3A3, 0x52F, 0x531, 0x556, 0x559, 0x58A, 0x58D, 0x58F,
    0x591, 0x5C7, 0x5D0, 0x5EA, 0x5EF, 0x5F4, 0x606, 0x61B, 0x61D, 0x6DC, 0x6DE, 0x70D,
    0x710, 0x74A, 0x74D, 0x7B1, 0x7C0, 0x7FA, 0x7FD, 0x82D, 0x830, 0x83E, 0x840, 0x85B,
    0x85E, 0x85E, 0x860, 0x86A, 0x870, 0x88E, 0x898, 0x8E1, 0x8E3, 0x983, 0x985, 0x98C,
    0x98F, 0x990, 0x993, 0x9A8, 0x9AA, 0x9B0, 0x9B2, 0x9B2, 0x9B6, 0x9B9, 0x9BC, 0x9C4,
    0x9C7, 0x9C8, 0x9CB, 0x9CE, 0x9D7, 0x9D7, 0x9DC, 0x9DD, 0x9DF, 0x9E3, 0x9E6, 0x9FE,
    0xA01, 0xA03, 0xA05, 0xA0A, 0xA0F, 0xA10, 0xA13, 0xA28, 0xA2A, 0xA30, 0xA32, 0xA33,
    0xA35, 0xA36, 0xA38, 0xA39, 0xA3C, 0xA3C, 0xA3E, 0xA42, 0xA47, 0xA48, 0xA4B, 0xA4D,
    0xA51, 0xA51, 0xA59, 0xA5C, 0xA5E, 0xA5E, 0xA66, 0xA76, 0xA81, 0xA83, 0xA85, 0xA8D,
    0xA8F, 0xA91, 0xA93, 0xAA8, 0xAAA, 0xAB0, 0xAB2, 0xAB3, 0xAB5, 0xAB9, 0xABC, 0xAC5,
    0xAC7, 0xAC9, 0xACB, 0xACD, 0xAD0, 0xAD0, 0xAE0, 0xAE3, 0xAE6, 0xAF1, 0xAF9, 0xAFF,
    0xB01, 0xB03, 0xB05, 0xB0C, 0xB0F, 0xB10, 0xB13, 0xB28, 0xB2A, 0xB30, 0xB32, 0xB33,
    0xB35, 0xB39, 0xB3C, 0xB44, 0xB47, 0xB48, 0xB4B, 0xB4D, 0xB55, 0xB57, 0xB5C, 0xB5D,
    0xB5F, 0xB63, 0xB66, 0xB77, 0xB82, 0xB83, 0xB85, 0xB8A, 0xB8E, 0xB90, 0xB92, 0xB95,
    0xB99, 0xB9A, 0xB9C, 0xB9C, 0xB9E, 0xB9F, 0xBA3, 0xBA4, 0xBA8, 0xBAA, 0xBAE, 0xBB9,
    0xBBE, 0xBC2, 0xBC6, 0xBC8, 0xBCA, 0xBCD, 0xBD0, 0xBD0, 0xBD7, 0xBD7, 0xBE6, 0xBFA,
    0xC00, 0xC0C, 0xC0E, 0xC10, 0xC12, 0xC28, 0xC2A, 0xC39, 0xC3C, 0xC44, 0xC46, 0xC48,
    0xC4A, 0xC4D, 0xC55, 0xC56, 0xC58, 0xC5A, 0xC5D, 0xC5D, 0xC60, 0xC63, 0xC66, 0xC6F,
    0xC77, 0xC8C, 0xC8E, 0xC90, 0xC92, 0xCA8, 0xCAA, 0xCB3, 0xCB5, 0xCB9, 0xCBC, 0xCC4,
    0xCC6, 0xCC8, 0xCCA, 0xCCD, 0xCD5, 0xCD6, 0xCDD, 0xCDE, 0xCE0, 0xCE3, 0xCE6, 0xCEF,
    0xCF1, 0xCF2, 0xD00, 0xD0C, 0xD0E, 0xD10, 0xD12, 0xD44, 0xD46, 0xD48, 0xD4A, 0xD4F,
    0xD54, 0xD63, 0xD66, 0xD7F, 0xD81, 0xD83, 0xD85, 0xD96, 0xD9A, 0xDB1, 0xDB3, 0xDBB,
    0xDBD, 0xDBD, 0xDC0, 0xDC6, 0xDCA, 0xDCA, 0xDCF, 0xDD4, 0xDD6, 0xDD6, 0xDD8, 0xDDF,
    0xDE6, 0xDEF, 0xDF2, 0xDF4, 0xE01, 0xE3A, 0xE3F, 0xE5B, 0xE81, 0xE82, 0xE84, 0xE84,
    0xE86, 0xE8A, 0xE8C, 0xEA3, 0xEA5, 0xEA5, 0xEA7, 0xEBD, 0xEC0, 0xEC4, 0xEC6, 0xEC6,
    0xEC8, 0xECD, 0xED0, 0xED9, 0xEDC, 0xEDF, 0xF00, 0xF47, 0xF49, 0xF6C, 0xF71, 0xF97,
    0xF99, 0xFBC, 0xFBE, 0xFCC, 0xFCE, 0xFDA, 0x1000, 0x10C5, 0x10C7, 0x10C7, 0x10CD, 0x10CD,
    0x10D0, 0x115E, 0x1161, 0x1248, 0x124A, 0x124D, 0x1250, 0x1256, 0x1258, 0x1258, 0x125A, 0x125D,
    0x1260, 0x1288, 0x128A, 0x128D, 0x1290, 0x12B0, 0x12B2, 0x12B5, 0x12B8, 0x12BE, 0x12C0, 0x12C0,
    0x12C2, 0x12C5, 0x12C8, 0x12D6, 0x12D8, 0x1310, 0x1312, 0x1315, 0x1318, 0x135A, 0x135D, 0x137C,
    0x1380, 0x1399, 0x13A0, 0x13F5, 0x13F8, 0x13FD, 0x1400, 0x167F, 0x1681, 0x169C, 0x16A0, 0x16F8,
    0x1700, 0x1715, 0x171F, 0x1736, 0x1740, 0x1753, 0x1760, 0x176C, 0x176E, 0x1770, 0x1772, 0x1773,
    0x1780, 0x17B3, 0x17B6, 0x17DD, 0x17E0, 0x17E9, 0x17F0, 0x17F9, 0x1800, 0x180A, 0x1810, 0x1819,
    0x1820, 0x1878, 0x1880, 0x18AA, 0x18B0, 0x18F5, 0x1900, 0x191E, 0x1920, 0x192B, 0x1930, 0x193B,
    0x1940, 0x1940, 0x1944, 0x196D, 0x1970, 0x1974, 0x1980, 0x19AB, 0x19B0, 0x19C9, 0x19D0, 0x19DA,
    0x19DE, 0x1A1B, 0x1A1E, 0x1A5E, 0x1A60, 0x1A7C, 0x1A7F, 0x1A89, 0x1A90, 0x1A99, 0x1AA0, 0x1AAD,
    0x1AB0, 0x1ACE, 0x1B00, 0x1B4C, 0x1B50, 0x1B7E, 0x1B80, 0x1BF3, 0x1BFC, 0x1C37, 0x1C3B, 0x1C49,
    0x1C4D, 0x1C88, 0x1C90, 0x1CBA, 0x1CBD, 0x1CC7, 0x1CD0, 0x1CFA, 0x1D00, 0x1F15, 0x1F18, 0x1F1D,
    0x1F20, 0x1F45, 0x1F48, 0x1F4D, 0x1F50, 0x1F57, 0x1F59, 0x1F59, 0x1F5B, 0x1F5B, 0x1F5D, 0x1F5D,
    0x1F5F, 0x1F7D, 0x1F80, 0x1FB4, 0x1FB6, 0x1FC4, 0x1FC6, 0x1FD3, 0x1FD6, 0x1FDB, 0x1FDD, 0x1FEF,
    0x1FF2, 0x1FF4, 0x1FF6, 0x1FFE, 0x2010, 0x2027, 0x2030, 0x205E, 0x2070, 0x2071, 0x2074, 0x208E,
    0x2090, 0x209C, 0x20A0, 0x20C0, 0x20D0, 0x20F0, 0x2100, 0x218B, 0x2190, 0x2426, 0x2440, 0x244A,
    0x2460, 0x27FF, 0x2801, 0x2B73, 0x2B76, 0x2B95, 0x2B97, 0x2CF3, 0x2CF9, 0x2D25, 0x2D27, 0x2D27,
    0x2D2D, 0x2D2D, 0x2D30, 0x2D67, 0x2D6F, 0x2D70, 0x2D7F, 0x2D96, 0x2DA0, 0x2DA6, 0x2DA8, 0x2DAE,
    0x2DB0, 0x2DB6, 0x2DB8, 0x2DBE, 0x2DC0, 0x2DC6, 0x2DC8, 0x2DCE, 0x2DD0, 0x2DD6, 0x2DD8, 0x2DDE,
    0x2DE0, 0x2E5D, 0x2E80, 0x2E99, 0x2E9B, 0x2EF3, 0x2F00, 0x2FD5, 0x2FF0, 0x2FFB, 0x3001, 0x303F,
    0x3041, 0x3096, 0x3099, 0x30FF, 0x3105, 0x312F, 0x3131, 0x3163, 0x3165, 0x318E, 0x3190, 0x31E3,
    0x31F0, 0x321E, 0x3220, 0xA48C, 0xA490, 0xA4C6, 0xA4D0, 0xA62B, 0xA640, 0xA6F7, 0xA700, 0xA7CA,
    0xA7D0, 0xA7D1, 0xA7D3, 0xA7D3, 0xA7D5, 0xA7D9, 0xA7F2, 0xA82C, 0xA830, 0xA839, 0xA840, 0xA877,
    0xA880, 0xA8C5, 0xA8CE, 0xA8D9, 0xA8E0, 0xA953, 0xA95F, 0xA97C, 0xA980, 0xA9CD, 0xA9CF, 0xA9D9,
    0xA9DE, 0xA9FE, 0xAA00, 0xAA36, 0xAA40, 0xAA4D, 0xAA50, 0xAA59, 0xAA5C, 0xAAC2, 0xAADB, 0xAAF6,
    0xAB01, 0xAB06, 0xAB09, 0xAB0E, 0xAB11, 0xAB16, 0xAB20, 0xAB26, 0xAB28, 0xAB2E, 0xAB30, 0xAB6B,
    0xAB70, 0xABED, 0xABF0, 0xABF9, 0xAC00, 0xD7A3, 0xD7B0, 0xD7C6, 0xD7CB, 0xD7FB, 0xF900, 0xFA6D,
    0xFA70, 0xFAD9, 0xFB00, 0xFB06, 0xFB13, 0xFB17, 0xFB1D, 0xFB36, 0xFB38, 0xFB3C, 0xFB3E, 0xFB3E,
    0xFB40, 0xFB41, 0xFB43, 0xFB44, 0xFB46, 0xFBC2, 0xFBD3, 0xFD8F, 0xFD92, 0xFDC7, 0xFDCF, 0xFDCF,
    0xFDF0, 0xFDFF, 0xFE10, 0xFE19, 0xFE20, 0xFE52, 0xFE54, 0xFE66, 0xFE68, 0xFE6B, 0xFE70, 0xFE74,
    0xFE76, 0xFEFC, 0xFF01, 0xFF9F, 0xFFA1, 0xFFBE, 0xFFC2, 0xFFC7, 0xFFCA, 0xFFCF, 0xFFD2, 0xFFD7,
    0xFFDA, 0xFFDC, 0xFFE0, 0xFFE6, 0xFFE8, 0xFFEE, 0xFFFC, 0xFFFD, 0x10000, 0x1000B, 0x1000D, 0x10026,
    0x10028, 0x1003A, 0x1003C, 0x1003D, 0x1003F, 0x1004D, 0x10050, 0x1005D, 0x10080, 0x100FA, 0x10100, 0x10102,
    0x10107, 0x10133, 0x10137, 0x1018E, 0x10190, 0x1019C, 0x101A0, 0x101A0, 0x101D0, 0x101FD, 0x10280, 0x1029C,
    0x102A0, 0x102D0, 0x102E0, 0x102FB, 0x10300, 0x10323, 0x1032D, 0x1034A, 0x10350, 0x1037A, 0x10380, 0x1039D,
    0x1039F, 0x103C3, 0x103C8, 0x103D5, 0x10400, 0x1049D, 0x104A0, 0x104A9, 0x104B0, 0x104D3, 0x104D8, 0x104FB,
    0x10500, 0x10527, 0x10530, 0x10563, 0x1056F, 0x1057A, 0x1057C, 0x1058A, 0x1058C, 0x10592, 0x10594, 0x10595,
    0x10597, 0x105A1, 0x105A3, 0x105B1, 0x105B3, 0x105B9, 0x105BB, 0x105BC, 0x10600, 0x10736, 0x10740, 0x10755,
    0x10760, 0x10767, 0x10780, 0x10785, 0x10787, 0x107B0, 0x107B2, 0x107BA, 0x10800, 0x10805, 0x10808, 0x10808,
    0x1080A, 0x10835, 0x10837, 0x10838, 0x1083C, 0x1083C, 0x1083F, 0x10855, 0x10857, 0x1089E, 0x108A7, 0x108AF,
    0x108E0, 0x108F2, 0x108F4, 0x108F5, 0x108FB, 0x1091B, 0x1091F, 0x10939, 0x1093F, 0x1093F, 0x10980, 0x109B7,
    0x109BC, 0x109CF, 0x109D2, 0x10A03, 0x10A05, 0x10A06, 0x10A0C, 0x10A13, 0x10A15, 0x10A17, 0x10A19, 0x10A35,
    0x10A38, 0x10A3A, 0x10A3F, 0x10A48, 0x10A50, 0x10A58, 0x10A60, 0x10A9F, 0x10AC0, 0x10AE6, 0x10AEB, 0x10AF6,
    0x10B00, 0x10B35, 0x10B39, 0x10B55, 0x10B58, 0x10B72, 0x10B78, 0x10B91, 0x10B99, 0x10B9C, 0x10BA9, 0x10BAF,
    0x10C00, 0x10C48, 0x10C80, 0x10CB2, 0x10CC0, 0x10CF2, 0x10CFA, 0x10D27, 0x10D30, 0x10D39, 0x10E60, 0x10E7E,
    0x10E80, 0x10EA9, 0x10EAB, 0x10EAD, 0x10EB0, 0x10EB1, 0x10F00, 0x10F27, 0x10F30, 0x10F59, 0x10F70, 0x10F89,
    0x10FB0, 0x10FCB, 0x10FE0, 0x10FF6, 0x11000, 0x1104D, 0x11052, 0x11075, 0x1107F, 0x110BC, 0x110BE, 0x110C2,
    0x110D0, 0x110E8, 0x110F0, 0x110F9, 0x11100, 0x11134, 0x11136, 0x11147, 0x11150, 0x11176, 0x11180, 0x111DF,
    0x111E1, 0x111F4, 0x11200, 0x11211, 0x11213, 0x1123E, 0x11280, 0x11286, 0x11288, 0x11288, 0x1128A, 0x1128D,
    0x1128F, 0x1129D, 0x1129F, 0x112A9, 0x112B0, 0x112EA, 0x112F0, 0x112F9, 0x11300, 0x11303, 0x11305, 0x1130C,
    0x1130F, 0x11310, 0x11313, 0x11328, 0x1132A, 0x11330, 0x11332, 0x11333, 0x11335, 0x11339, 0x1133B, 0x11344,
    0x11347, 0x11348, 0x1134B, 0x1134D, 0x11350, 0x11350, 0x11357, 0x11357, 0x1135D, 0x11363, 0x11366, 0x1136C,
    0x11370, 0x11374, 0x11400, 0x1145B, 0x1145D, 0x11461, 0x11480, 0x114C7, 0x114D0, 0x114D9, 0x11580, 0x115B5,
    0x115B8, 0x115DD, 0x11600, 0x11644, 0x11650, 0x11659, 0x11660, 0x1166C, 0x11680, 0x116B9, 0x116C0, 0x116C9,
    0x11700, 0x1171A, 0x1171D, 0x1172B, 0x11730, 0x11746, 0x11800, 0x1183B, 0x118A0, 0x118F2, 0x118FF, 0x11906,
    0x11909, 0x11909, 0x1190C, 0x11913, 0x11915, 0x11916, 0x11918, 0x11935, 0x11937, 0x11938, 0x1193B, 0x11946,
    0x11950, 0x11959, 0x119A0, 0x119A7, 0x119AA, 0x119D7, 0x119DA, 0x119E4, 0x11A00, 0x11A47, 0x11A50, 0x11AA2,
    0x11AB0, 0x11AF8, 0x11C00, 0x11C08, 0x11C0A, 0x11C36, 0x11C38, 0x11C45, 0x11C50, 0x11C6C, 0x11C70, 0x11C8F,
    0x11C92, 0x11CA7, 0x11CA9, 0x11CB6, 0x11D00, 0x11D06, 0x11D08, 0x11D09, 0x11D0B, 0x11D36, 0x11D3A, 0x11D3A,
    0x11D3C, 0x11D3D, 0x11D3F, 0x11D47, 0x11D50, 0x11D59, 0x11D60, 0x11D65, 0x11D67, 0x11D68, 0x11D6A, 0x11D8E,
    0x11D90, 0x11D91, 0x11D93, 0x11D98, 0x11DA0, 0x11DA9, 0x11EE0, 0x11EF8, 0x11FB0, 0x11FB0, 0x11FC0, 0x11FF1,
    0x11FFF, 0x12399, 0x12400, 0x1246E, 0x12470, 0x12474, 0x12480, 0x12543, 0x12F90, 0x12FF2, 0x13000, 0x1342E,
    0x14400, 0x14646, 0x16800, 0x16A38, 0x16A40, 0x16A5E, 0x16A60, 0x16A69, 0x16A6E, 0x16ABE, 0x16AC0, 0x16AC9,
    0x16AD0, 0x16AED, 0x16AF0, 0x16AF5, 0x16B00, 0x16B45, 0x16B50, 0x16B59, 0x16B5B, 0x16B61, 0x16B63, 0x16B77,
    0x16B7D, 0x16B8F, 0x16E40, 0x16E9A, 0x16F00, 0x16F4A, 0x16F4F, 0x16F87, 0x16F8F, 0x16F9F, 0x16FE0, 0x16FE4,
    0x16FF0, 0x16FF1, 0x17000, 0x187F7, 0x18800, 0x18CD5, 0x18D00, 0x18D08, 0x1AFF0, 0x1AFF3, 0x1AFF5, 0x1AFFB,
    0x1AFFD, 0x1AFFE, 0x1B000, 0x1B122, 0x1B150, 0x1B152, 0x1B164, 0x1B167, 0x1B170, 0x1B2FB, 0x1BC00, 0x1BC6A,
    0x1BC70, 0x1BC7C, 0x1BC80, 0x1BC88, 0x1BC90, 0x1BC99, 0x1BC9C, 0x1BC9F, 0x1CF00, 0x1CF2D, 0x1CF30, 0x1CF46,
    0x1CF50, 0x1CFC3, 0x1D000, 0x1D0F5, 0x1D100, 0x1D126, 0x1D129, 0x1D172, 0x1D17B, 0x1D1EA, 0x1D200, 0x1D245,
    0x1D2E0, 0x1D2F3, 0x1D300, 0x1D356, 0x1D360, 0x1D378, 0x1D400, 0x1D454, 0x1D456, 0x1D49C, 0x1D49E, 0x1D49F,
    0x1D4A2, 0x1D4A2, 0x1D4A5, 0x1D4A6, 0x1D4A9, 0x1D4AC, 0x1D4AE, 0x1D4B9, 0x1D4BB, 0x1D4BB, 0x1D4BD, 0x1D4C3,
    0x1D4C5, 0x1D505, 0x1D507, 0x1D50A, 0x1D50D, 0x1D514, 0x1D516, 0x1D51C, 0x1D51E, 0x1D539, 0x1D53B, 0x1D53E,
    0x1D540, 0x1D544, 0x1D546, 0x1D546, 0x1D54A, 0x1D550, 0x1D552, 0x1D6A5, 0x1D6A8, 0x1D7CB, 0x1D7CE, 0x1DA8B,
    0x1DA9B, 0x1DA9F, 0x1DAA1, 0x1DAAF, 0x1DF00, 0x1DF1E, 0x1E000, 0x1E006, 0x1E008, 0x1E018, 0x1E01B, 0x1E021,
    0x1E023, 0x1E024, 0x1E026, 0x1E02A, 0x1E100, 0x1E12C, 0x1E130, 0x1E13D, 0x1E140, 0x1E149, 0x1E14E, 0x1E14F,
    0x1E290, 0x1E2AE, 0x1E2C0, 0x1E2F9, 0x1E2FF, 0x1E2FF, 0x1E7E0, 0x1E7E6, 0x1E7E8, 0x1E7EB, 0x1E7ED, 0x1E7EE,
    0x1E7F0, 0x1E7FE, 0x1E800, 0x1E8C4, 0x1E8C7, 0x1E8D6, 0x1E900, 0x1E94B, 0x1E950, 0x1E959, 0x1E95E, 0x1E95F,
    0x1EC71, 0x1ECB4, 0x1ED01, 0x1ED3D, 0x1EE00, 0x1EE03, 0x1EE05, 0x1EE1F, 0x1EE21, 0x1EE22, 0x1EE24, 0x1EE24,
    0x1EE27, 0x1EE27, 0x1EE29, 0x1EE32, 0x1EE34, 0x1EE37, 0x1EE39, 0x1EE39, 0x1EE3B, 0x1EE3B, 0x1EE42, 0x1EE42,
    0x1EE47, 0x1EE47, 0x1EE49, 0x1EE49, 0x1EE4B, 0x1EE4B, 0x1EE4D, 0x1EE4F, 0x1EE51, 0x1EE52, 0x1EE54, 0x1EE54,
    0x1EE57, 0x1EE57, 0x1EE59, 0x1EE59, 0x1EE5B, 0x1EE5B, 0x1EE5D, 0x1EE5D, 0x1EE5F, 0x1EE5F, 0x1EE61, 0x1EE62,
    0x1EE64, 0x1EE64, 0x1EE67, 0x1EE6A, 0x1EE6C, 0x1EE72, 0x1EE74, 0x1EE77, 0x1EE79, 0x1EE7C, 0x1EE7E, 0x1EE7E,
    0x1EE80, 0x1EE89, 0x1EE8B, 0x1EE9B, 0x1EEA1, 0x1EEA3, 0x1EEA5, 0x1EEA9, 0x1EEAB, 0x1EEBB, 0x1EEF0, 0x1EEF1,
    0x1F000, 0x1F02B, 0x1F030, 0x1F093, 0x1F0A0, 0x1F0AE, 0x1F0B1, 0x1F0BF, 0x1F0C1, 0x1F0CF, 0x1F0D1, 0x1F0F5,
    0x1F100, 0x1F1AD, 0x1F1E6, 0x1F202, 0x1F210, 0x1F23B, 0x1F240, 0x1F248, 0x1F250, 0x1F251, 0x1F260, 0x1F265,
    0x1F300, 0x1F6D7, 0x1F6DD, 0x1F6EC, 0x1F6F0, 0x1F6FC, 0x1F700, 0x1F773, 0x1F780, 0x1F7D8, 0x1F7E0, 0x1F7EB,
    0x1F7F0, 0x1F7F0, 0x1F800, 0x1F80B, 0x1F810, 0x1F847, 0x1F850, 0x1F859, 0x1F860, 0x1F887, 0x1F890, 0x1F8AD,
    0x1F8B0, 0x1F8B1, 0x1F900, 0x1FA53, 0x1FA60, 0x1FA6D, 0x1FA70, 0x1FA74, 0x1FA78, 0x1FA7C, 0x1FA80, 0x1FA86,
    0x1FA90, 0x1FAAC, 0x1FAB0, 0x1FABA, 0x1FAC0, 0x1FAC5, 0x1FAD0, 0x1FAD9, 0x1FAE0, 0x1FAE7, 0x1FAF0, 0x1FAF6,
    0x1FB00, 0x1FB92, 0x1FB94, 0x1FBCA, 0x1FBF0, 0x1FBF9, 0x20000, 0x2A6DF, 0x2A700, 0x2B738, 0x2B740, 0x2B81D,
    0x2B820, 0x2CEA1, 0x2CEB0, 0x2EBE0, 0x2F800, 0x2FA1D, 0x30000, 0x3134A,
]
// END GENERATED: unicode14-safe-ranges

private func isSafeScalar(_ v: UInt32) -> Bool {
    if v >= 0x20 && v <= 0x7e { return true }
    var lo = 0
    var hi = kUnicode14SafeRangesFlat.count / 2 - 1
    while lo <= hi {
        let mid = (lo + hi) / 2
        let s = kUnicode14SafeRangesFlat[2 * mid]
        let e = kUnicode14SafeRangesFlat[2 * mid + 1]
        if v < s { hi = mid - 1 } else if v > e { lo = mid + 1 } else { return true }
    }
    return false
}

private func firstUnsafeScalar(_ s: String) -> UInt32? {
    for sc in s.unicodeScalars where !isSafeScalar(sc.value) { return sc.value }
    return nil
}

private func isNfc(_ s: String) -> Bool {
    return s.precomposedStringWithCanonicalMapping.unicodeScalars.elementsEqual(s.unicodeScalars)
}

/// Mirrors v11_contract.check_v11_repertoire_and_nfc: every string value AND object key must be inside the Unicode 14
/// safe repertoire (checked first) and NFC.
private func checkRepertoireAndNfc(_ v: JsonValue, path: String, label: String) throws {
    switch v {
    case .string(let s):
        try checkStringRepertoireAndNfc(s, path: path, label: label)
    case .object(let d):
        for (k, child) in d {
            try checkStringRepertoireAndNfc(k, path: path + "/<key>", label: label)
            try checkRepertoireAndNfc(child, path: path + "/" + displayEscape(k, escapeBackslash: true), label: label)
        }
    case .array(let a):
        for (i, child) in a.enumerated() {
            try checkRepertoireAndNfc(child, path: path + "[\(i)]", label: label)
        }
    default:
        return
    }
}

private func checkStringRepertoireAndNfc(_ s: String, path: String, label: String) throws {
    if let bad = firstUnsafeScalar(s) {
        throw SignerError.policy("\(label) \(path) contains U+\(String(bad, radix: 16, uppercase: true)) outside the Unicode 14.0 safe repertoire")
    }
    if !isNfc(s) {
        throw SignerError.policy("\(label) \(path) is not NFC-normalized")
    }
}

/// Everything shown to the owner is passed through this: scalars outside the Unicode 14 safe repertoire (controls incl.
/// ESC/DEL/C1/newline, BiDi and zero-width marks, ...) are shown as `\u{XXXX}`, never emitted raw to the terminal.
private func displayEscape(_ s: String, escapeBackslash: Bool) -> String {
    var out = ""
    for sc in s.unicodeScalars {
        if sc.value == 0x5c && escapeBackslash {
            out += "\\\\"
        } else if isSafeScalar(sc.value) {
            out.unicodeScalars.append(sc)
        } else {
            out += "\\u{\(String(sc.value, radix: 16, uppercase: true))}"
        }
    }
    return out
}

// MARK: - Strict JSON parser & RFC 8785 serializer (integers only)

private enum JsonValue {
    case null
    case bool(Bool)
    case int(Int64)
    case string(String)
    case array([JsonValue])
    case object([String: JsonValue])

    var asObject: [String: JsonValue]? {
        if case .object(let d) = self { return d }
        return nil
    }
    var asArray: [JsonValue]? {
        if case .array(let a) = self { return a }
        return nil
    }
    var asString: String? {
        if case .string(let s) = self { return s }
        return nil
    }
    var asInt: Int64? {
        if case .int(let i) = self { return i }
        return nil
    }
    var asBool: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }
    var isNull: Bool {
        if case .null = self { return true }
        return false
    }
}

private struct StrictJsonParser {
    private let bytes: [UInt8]
    private var idx: Int = 0

    init(_ data: Data) throws {
        guard data.count <= kMaxInputBytes else {
            throw SignerError.json("input exceeds \(kMaxInputBytes) byte limit")
        }
        guard String(data: data, encoding: .utf8) != nil else {
            throw SignerError.json("input is not valid UTF-8")
        }
        self.bytes = Array(data)
    }

    mutating func parseDocument() throws -> JsonValue {
        skipWhitespace()
        let val = try parseValue(depth: 0)
        skipWhitespace()
        guard idx == bytes.count else {
            throw SignerError.json("trailing bytes after JSON root at offset \(idx)")
        }
        return val
    }

    private mutating func skipWhitespace() {
        while idx < bytes.count {
            switch bytes[idx] {
            case 0x20, 0x09, 0x0a, 0x0d: idx += 1
            default: return
            }
        }
    }

    private mutating func parseValue(depth: Int) throws -> JsonValue {
        guard depth <= kMaxJsonDepth else {
            throw SignerError.json("JSON nesting exceeds depth \(kMaxJsonDepth)")
        }
        skipWhitespace()
        guard idx < bytes.count else {
            throw SignerError.json("unexpected EOF")
        }
        switch bytes[idx] {
        case 0x7b: return try parseObject(depth: depth + 1) // '{'
        case 0x5b: return try parseArray(depth: depth + 1)  // '['
        case 0x22: return .string(try parseString())        // '"'
        case 0x74:                                          // 't'
            try expectLiteral("true")
            return .bool(true)
        case 0x66:                                          // 'f'
            try expectLiteral("false")
            return .bool(false)
        case 0x6e:                                          // 'n'
            try expectLiteral("null")
            return .null
        case 0x2d, 0x30...0x39:
            return try parseNumber()
        default:
            throw SignerError.json("unexpected byte 0x\(String(bytes[idx], radix: 16)) at offset \(idx)")
        }
    }

    private mutating func expectLiteral(_ lit: String) throws {
        let litBytes = Array(lit.utf8)
        guard idx + litBytes.count <= bytes.count else {
            throw SignerError.json("truncated literal '\(lit)'")
        }
        for i in 0..<litBytes.count {
            if bytes[idx + i] != litBytes[i] {
                throw SignerError.json("invalid literal at offset \(idx)")
            }
        }
        idx += litBytes.count
    }

    private mutating func parseObject(depth: Int) throws -> JsonValue {
        idx += 1 // '{'
        skipWhitespace()
        var dict: [String: JsonValue] = [:]
        if idx < bytes.count && bytes[idx] == 0x7d {
            idx += 1
            return .object(dict)
        }
        while true {
            skipWhitespace()
            guard idx < bytes.count && bytes[idx] == 0x22 else {
                throw SignerError.json("expected object key string at offset \(idx)")
            }
            let key = try parseString()
            if dict[key] != nil {
                throw SignerError.json("duplicate object key '\(displayEscape(key, escapeBackslash: true))'")
            }
            skipWhitespace()
            guard idx < bytes.count && bytes[idx] == 0x3a else {
                throw SignerError.json("expected ':' after key at offset \(idx)")
            }
            idx += 1
            let val = try parseValue(depth: depth)
            dict[key] = val
            skipWhitespace()
            guard idx < bytes.count else {
                throw SignerError.json("unterminated object")
            }
            if bytes[idx] == 0x7d {
                idx += 1
                return .object(dict)
            }
            guard bytes[idx] == 0x2c else {
                throw SignerError.json("expected ',' or '}' in object at offset \(idx)")
            }
            idx += 1
        }
    }

    private mutating func parseArray(depth: Int) throws -> JsonValue {
        idx += 1 // '['
        skipWhitespace()
        var arr: [JsonValue] = []
        if idx < bytes.count && bytes[idx] == 0x5d {
            idx += 1
            return .array(arr)
        }
        while true {
            let val = try parseValue(depth: depth)
            arr.append(val)
            skipWhitespace()
            guard idx < bytes.count else {
                throw SignerError.json("unterminated array")
            }
            if bytes[idx] == 0x5d {
                idx += 1
                return .array(arr)
            }
            guard bytes[idx] == 0x2c else {
                throw SignerError.json("expected ',' or ']' in array at offset \(idx)")
            }
            idx += 1
        }
    }

    private mutating func parseHex4() throws -> UInt16 {
        guard idx + 4 <= bytes.count else {
            throw SignerError.json("truncated \\uXXXX escape")
        }
        var acc: UInt16 = 0
        for _ in 0..<4 {
            let b = bytes[idx]
            idx += 1
            acc <<= 4
            if b >= 0x30 && b <= 0x39 { acc |= UInt16(b - 0x30) }
            else if b >= 0x61 && b <= 0x66 { acc |= UInt16(b - 0x61 + 10) }
            else if b >= 0x41 && b <= 0x46 { acc |= UInt16(b - 0x41 + 10) }
            else { throw SignerError.json("invalid hex digit in \\uXXXX escape") }
        }
        return acc
    }

    private mutating func parseString() throws -> String {
        idx += 1 // opening '"'
        var outBytes: [UInt8] = []
        while idx < bytes.count {
            let b = bytes[idx]
            if b == 0x22 {
                idx += 1
                guard let s = String(bytes: outBytes, encoding: .utf8) else {
                    throw SignerError.json("invalid UTF-8 sequence in string")
                }
                return s
            }
            if b < 0x20 {
                throw SignerError.json("unescaped control byte 0x\(String(b, radix: 16)) in string")
            }
            if b == 0x5c { // '\'
                idx += 1
                guard idx < bytes.count else {
                    throw SignerError.json("truncated escape in string")
                }
                let esc = bytes[idx]
                idx += 1
                switch esc {
                case 0x22: outBytes.append(0x22)
                case 0x5c: outBytes.append(0x5c)
                case 0x2f: outBytes.append(0x2f)
                case 0x62: outBytes.append(0x08)
                case 0x66: outBytes.append(0x0c)
                case 0x6e: outBytes.append(0x0a)
                case 0x72: outBytes.append(0x0d)
                case 0x74: outBytes.append(0x09)
                case 0x75:
                    let u1 = try parseHex4()
                    if u1 >= 0xd800 && u1 <= 0xdbff {
                        guard idx + 2 <= bytes.count && bytes[idx] == 0x5c && bytes[idx + 1] == 0x75 else {
                            throw SignerError.json("lone high surrogate in string")
                        }
                        idx += 2
                        let u2 = try parseHex4()
                        guard u2 >= 0xdc00 && u2 <= 0xdfff else {
                            throw SignerError.json("invalid low surrogate in string")
                        }
                        let cp = 0x10000 + ((UInt32(u1 - 0xd800) << 10) | UInt32(u2 - 0xdc00))
                        guard let scalar = UnicodeScalar(cp) else {
                            throw SignerError.json("invalid Unicode scalar")
                        }
                        outBytes.append(contentsOf: String(scalar).utf8)
                    } else if u1 >= 0xdc00 && u1 <= 0xdfff {
                        throw SignerError.json("lone low surrogate in string")
                    } else {
                        guard let scalar = UnicodeScalar(UInt32(u1)) else {
                            throw SignerError.json("invalid Unicode scalar")
                        }
                        outBytes.append(contentsOf: String(scalar).utf8)
                    }
                default:
                    throw SignerError.json("invalid escape sequence in string")
                }
            } else {
                outBytes.append(b)
                idx += 1
            }
        }
        throw SignerError.json("unterminated string")
    }

    /// Integers only. Records and briefings contain no fractional or exponent numbers; any such token is refused
    /// (fail closed) rather than serialized by a formatter that is not RFC 8785's ECMAScript Number-to-String.
    private mutating func parseNumber() throws -> JsonValue {
        let start = idx
        if bytes[idx] == 0x2d { idx += 1 } // '-'
        guard idx < bytes.count else { throw SignerError.json("truncated number") }
        if bytes[idx] == 0x30 {
            idx += 1
            if idx < bytes.count && bytes[idx] >= 0x30 && bytes[idx] <= 0x39 {
                throw SignerError.json("leading zero in JSON number")
            }
        } else if bytes[idx] >= 0x31 && bytes[idx] <= 0x39 {
            while idx < bytes.count && bytes[idx] >= 0x30 && bytes[idx] <= 0x39 { idx += 1 }
        } else {
            throw SignerError.json("invalid number at offset \(start)")
        }
        if idx < bytes.count && (bytes[idx] == 0x2e || bytes[idx] == 0x65 || bytes[idx] == 0x45) {
            throw SignerError.json("fractional or exponent-form number at offset \(start) refused (this helper accepts integers only)")
        }
        let raw = String(bytes: bytes[start..<idx], encoding: .utf8)!
        if raw == "-0" {
            throw SignerError.json("non-canonical -0 integer")
        }
        guard let iVal = Int64(raw) else {
            throw SignerError.json("integer out of Int64 range: \(raw)")
        }
        return .int(iVal)
    }
}

private func jcsEscapeString(_ s: String) -> String {
    var out = "\""
    for scalar in s.unicodeScalars {
        switch scalar.value {
        case 0x22: out.append("\\\"")
        case 0x5c: out.append("\\\\")
        case 0x08: out.append("\\b")
        case 0x0c: out.append("\\f")
        case 0x0a: out.append("\\n")
        case 0x0d: out.append("\\r")
        case 0x09: out.append("\\t")
        case 0x00...0x1f:
            out.append(String(format: "\\u%04x", scalar.value))
        default:
            out.unicodeScalars.append(scalar)
        }
    }
    out.append("\"")
    return out
}

private func jcsSerialize(_ val: JsonValue) throws -> String {
    switch val {
    case .null: return "null"
    case .bool(let b): return b ? "true" : "false"
    case .int(let i):
        guard i >= -kMaxSafeInt && i <= kMaxSafeInt else {
            throw SignerError.json("integer exceeds IEEE 754 safe JCS range: \(i)")
        }
        return String(i)
    case .string(let s):
        return jcsEscapeString(s)
    case .array(let items):
        let parts = try items.map { try jcsSerialize($0) }
        return "[" + parts.joined(separator: ",") + "]"
    case .object(let dict):
        // RFC 8785 §3.2.3: sort member names by UTF-16 code unit order
        let sortedKeys = dict.keys.sorted { a, b in
            a.utf16.lexicographicallyPrecedes(b.utf16)
        }
        let parts = try sortedKeys.map { k -> String in
            let v = dict[k]!
            return "\(jcsEscapeString(k)):\(try jcsSerialize(v))"
        }
        return "{" + parts.joined(separator: ",") + "}"
    }
}

private func parseStrictCanonicalJcs(_ data: Data, label: String) throws -> (JsonValue, Data) {
    var parser = try StrictJsonParser(data)
    let val = try parser.parseDocument()
    let canonicalStr = try jcsSerialize(val)
    let canonicalData = Data(canonicalStr.utf8)
    guard canonicalData == data else {
        throw SignerError.policy("\(label) is not byte-identical canonical RFC 8785 JCS")
    }
    return (val, canonicalData)
}

// MARK: - Secure file I/O (no-follow, owner-only, exclusive 0600 atomic publish)

private func readRegularFileNoFollow(_ path: String, label: String, requirePrivate: Bool = false) throws -> Data {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
    guard fd >= 0 else {
        throw SignerError.io("cannot open \(label) '\(path)': \(String(cString: strerror(errno)))")
    }
    defer { close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0 else {
        throw SignerError.io("fstat failed on \(label) '\(path)'")
    }
    guard (st.st_mode & S_IFMT) == S_IFREG else {
        throw SignerError.io("\(label) '\(path)' is not a regular file")
    }
    if requirePrivate {
        guard st.st_uid == getuid() else {
            throw SignerError.io("\(label) '\(path)' is not owned by the invoking user")
        }
        guard (st.st_mode & 0o077) == 0 else {
            throw SignerError.io("\(label) '\(path)' is accessible by group/others (mode must be 0600 or stricter)")
        }
    }
    guard st.st_size >= 0 && st.st_size <= kMaxInputBytes else {
        throw SignerError.io("\(label) '\(path)' exceeds size limit")
    }
    var buf = [UInt8](repeating: 0, count: Int(st.st_size))
    var total = 0
    while total < buf.count {
        let n = buf.withUnsafeMutableBytes { raw in
            read(fd, raw.baseAddress!.advanced(by: total), raw.count - total)
        }
        if n < 0 {
            if errno == EINTR { continue }
            throw SignerError.io("read failed on \(label): \(String(cString: strerror(errno)))")
        }
        if n == 0 { break }
        total += n
    }
    return Data(buf[0..<total])
}

private let kRenameExcl: UInt32 = 0x0000_0004 // <sys/stdio.h> RENAME_EXCL

private func writeFileAtomic0600(_ path: String, data: Data, allowOverwrite: Bool, label: String) throws {
    let url = URL(fileURLWithPath: path)
    let parent = url.deletingLastPathComponent().path
    let leaf = url.lastPathComponent
    guard !leaf.isEmpty && leaf != "." && leaf != ".." else {
        throw SignerError.io("invalid output filename for \(label)")
    }
    let dirFd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard dirFd >= 0 else {
        throw SignerError.io("cannot open parent directory '\(parent)' for \(label)")
    }
    defer { close(dirFd) }

    if allowOverwrite {
        var existingStat = stat()
        if fstatat(dirFd, leaf, &existingStat, AT_SYMLINK_NOFOLLOW) == 0, (existingStat.st_mode & S_IFMT) != S_IFREG {
            throw SignerError.io("\(label) destination '\(path)' is not a regular file")
        }
    }

    var rnd = [UInt8](repeating: 0, count: 12)
    guard SecRandomCopyBytes(kSecRandomDefault, rnd.count, &rnd) == errSecSuccess else {
        throw SignerError.crypto("SecRandomCopyBytes failed")
    }
    let tmpName = ".tendcf-tmp-\(hexEncode(Data(rnd)))"
    let tmpFd = openat(dirFd, tmpName, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard tmpFd >= 0 else {
        throw SignerError.io("cannot create temp file for \(label): \(String(cString: strerror(errno)))")
    }
    var cleanupTmp = true
    defer {
        close(tmpFd)
        if cleanupTmp {
            _ = unlinkat(dirFd, tmpName, 0)
        }
    }

    var written = 0
    let bytes = Array(data)
    while written < bytes.count {
        let n = bytes.withUnsafeBytes { raw in
            write(tmpFd, raw.baseAddress!.advanced(by: written), bytes.count - written)
        }
        if n < 0 {
            if errno == EINTR { continue }
            throw SignerError.io("write failed for \(label): \(String(cString: strerror(errno)))")
        }
        guard n != 0 else {
            throw SignerError.io("write made no progress for \(label)")
        }
        written += n
    }
    if fchmod(tmpFd, 0o600) != 0 {
        throw SignerError.io("fchmod 0600 failed for \(label)")
    }
    // Durability is checked, not assumed: F_FULLFSYNC, falling back to fsync only where the FS lacks F_FULLFSYNC.
    if fcntl(tmpFd, F_FULLFSYNC) != 0 {
        let err = errno
        guard err == ENOTSUP || err == EINVAL || err == ENOTTY else {
            throw SignerError.io("F_FULLFSYNC failed for \(label): \(String(cString: strerror(err)))")
        }
        guard fsync(tmpFd) == 0 else {
            throw SignerError.io("fsync failed for \(label): \(String(cString: strerror(errno)))")
        }
    }
    if allowOverwrite {
        guard renameat(dirFd, tmpName, dirFd, leaf) == 0 else {
            throw SignerError.io("atomic rename failed for \(label): \(String(cString: strerror(errno)))")
        }
    } else {
        // RENAME_EXCL is atomic: it fails with EEXIST instead of replacing anything another process created meanwhile.
        guard renameatx_np(dirFd, tmpName, dirFd, leaf, kRenameExcl) == 0 else {
            if errno == EEXIST {
                throw SignerError.io("\(label) already exists at '\(path)' (refusing overwrite)")
            }
            throw SignerError.io("atomic exclusive rename failed for \(label): \(String(cString: strerror(errno)))")
        }
    }
    cleanupTmp = false
    if fsync(dirFd) != 0 {
        throw SignerError.io("\(label) was written to '\(path)' but the directory entry could not be flushed: \(String(cString: strerror(errno)))")
    }
}

// MARK: - SE key envelope (Ruling A Branch A1)

/// Consent mode fixed at key creation (operator ruling 2026-12-25, MEDIUM-5, Option 1). It is bound into the key blob's
/// HKDF sharedInfo and AES-GCM AAD, so editing it in the blob JSON makes the seed fail to unwrap.
///  - strict:    the key signs per-change approvals only (`sign`). `sign-governance` refuses it.
///  - delegated: the key may also sign owner-authenticated governance records (`sign-governance`), Design A (map §12 items 2, 9).
private enum ConsentMode: String {
    case strict
    case delegated
}

private struct KeyEnvelope {
    let consentMode: ConsentMode
    let host: String
    let keyId: String
    let sePubX963: Data
    let sePrivBlob: Data
    let ephPubX963: Data
    let salt: Data
    let sealedCombined: Data

    func aadAndInfo() -> Data {
        let s = "tendcf-owner-key-v\(kBlobFormatVersion)\u{0}\(kBlobPurpose)\u{0}\(consentMode.rawValue)\u{0}\(host)\u{0}\(keyId)\u{0}\(hexEncode(sePubX963))\u{0}\(hexEncode(ephPubX963))"
        return Data(s.utf8)
    }

    func toCanonicalJson() throws -> Data {
        let obj: JsonValue = .object([
            "aes_gcm_combined_b64": .string(sealedCombined.base64EncodedString()),
            "consent_mode": .string(consentMode.rawValue),
            "ephemeral_public_key_x963_b64": .string(ephPubX963.base64EncodedString()),
            "format_version": .int(kBlobFormatVersion),
            "host": .string(host),
            "key_id": .string(keyId),
            "purpose": .string(kBlobPurpose),
            "salt_b64": .string(salt.base64EncodedString()),
            "se_private_key_blob_b64": .string(sePrivBlob.base64EncodedString()),
            "se_public_key_x963_b64": .string(sePubX963.base64EncodedString()),
        ])
        return Data((try jcsSerialize(obj)).utf8)
    }

    static func parse(_ data: Data, expectedHost: String) throws -> KeyEnvelope {
        let (rootVal, _) = try parseStrictCanonicalJcs(data, label: "key blob")
        guard let obj = rootVal.asObject else {
            throw SignerError.policy("key blob root must be a JSON object")
        }
        let expectedKeys: Set<String> = [
            "format_version", "purpose", "consent_mode", "host", "key_id",
            "se_public_key_x963_b64", "se_private_key_blob_b64",
            "ephemeral_public_key_x963_b64", "salt_b64", "aes_gcm_combined_b64",
        ]
        // Version first, so a format-1 blob (no consent_mode) is reported as an old format, not as "missing fields".
        guard obj["format_version"]?.asInt == kBlobFormatVersion else {
            throw SignerError.policy("unsupported key blob format_version (this helper reads format \(kBlobFormatVersion), which records a fixed consent_mode; re-create the key with 'init --consent-mode strict|delegated')")
        }
        guard let modeRaw = obj["consent_mode"]?.asString, let mode = ConsentMode(rawValue: modeRaw) else {
            throw SignerError.policy("key blob consent_mode is required and must be 'strict' or 'delegated'; re-create the key with 'init --consent-mode strict|delegated'")
        }
        guard Set(obj.keys) == expectedKeys else {
            throw SignerError.policy("key blob contains unexpected or missing fields")
        }
        guard obj["purpose"]?.asString == kBlobPurpose else {
            throw SignerError.policy("unexpected key blob purpose")
        }
        let blobHost = try validateEd25519KeyId(obj["host"]?.asString ?? "", label: "blob.host")
        guard blobHost == expectedHost else {
            throw SignerError.policy("key blob host mismatch (per-host key boundary)")
        }
        let keyId = try validateEd25519KeyId(obj["key_id"]?.asString ?? "", label: "blob.key_id")

        func decodeB64(_ k: String) throws -> Data {
            guard let s = obj[k]?.asString, let d = Data(base64Encoded: s), !d.isEmpty else {
                throw SignerError.policy("invalid base64 in key blob field '\(k)'")
            }
            return d
        }
        let sePub = try decodeB64("se_public_key_x963_b64")
        let seBlob = try decodeB64("se_private_key_blob_b64")
        let ephPub = try decodeB64("ephemeral_public_key_x963_b64")
        let salt = try decodeB64("salt_b64")
        let sealed = try decodeB64("aes_gcm_combined_b64")
        guard salt.count == 32 else {
            throw SignerError.policy("key blob salt must be 32 bytes")
        }
        guard sealed.count == 12 + 32 + 16 else {
            throw SignerError.policy("key blob sealed ciphertext has unexpected length")
        }
        return KeyEnvelope(
            consentMode: mode,
            host: blobHost,
            keyId: keyId,
            sePubX963: sePub,
            sePrivBlob: seBlob,
            ephPubX963: ephPub,
            salt: salt,
            sealedCombined: sealed
        )
    }
}

private func isInteractionNotAllowedError(_ error: NSError) -> Bool {
    var current: NSError? = error
    var seen = Set<ObjectIdentifier>()
    while let err = current, seen.insert(ObjectIdentifier(err)).inserted {
        if (err.domain == LAError.errorDomain && err.code == LAError.Code.notInteractive.rawValue)
            || (err.domain == NSOSStatusErrorDomain && err.code == Int(errSecInteractionNotAllowed)) {
            return true
        }
        current = err.userInfo[NSUnderlyingErrorKey] as? NSError
    }
    return false
}

private func requireNoninteractiveAgreementRefusal(_ agreement: () throws -> Void) throws {
    do {
        try agreement()
    } catch {
        let err = error as NSError
        guard isInteractionNotAllowedError(err) else {
            throw SignerError.crypto("Secure Enclave non-interactive check failed with unexpected error (\(err.domain):\(err.code)): \(err.localizedDescription)")
        }
        return
    }
    throw SignerError.policy("refused: the Secure Enclave key performed a key agreement with user interaction disabled")
}

/// Checks the pinned public key and requires an explicit interaction-not-allowed result from key agreement.
private func requireNoninteractiveSeAgreementRefusal(_ env: KeyEnvelope) throws {
    let noUi = LAContext()
    noUi.interactionNotAllowed = true
    let ephPub = try P256.KeyAgreement.PublicKey(x963Representation: env.ephPubX963)
    let sePriv = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: env.sePrivBlob,
        authenticationContext: noUi
    )
    guard sePriv.publicKey.x963Representation == env.sePubX963 else {
        throw SignerError.crypto("SE public key mismatch against key blob")
    }
    try requireNoninteractiveAgreementRefusal {
        _ = try sePriv.sharedSecretFromKeyAgreement(with: ephPub)
    }
}

// MARK: - Foreground owner-attended console enforcement (N3 / N6 / E10)

// Environment markers that identify an agent/automation session. They are advisory (a same-UID process can unset
// them) and exist so the common accidental case fails with a clear message. The kernel-level checks below do not
// depend on them.
private let kAgentSessionEnvMarkers: [String] = [
    "PASEO_AGENT_ID", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED",
    "TENDCF_AGENT_SESSION",
]

private func consoleRefusal(_ check: String, _ detail: String) -> SignerError {
    return SignerError.tty(
        "refused by check '\(check)': \(detail). Run this command yourself from a terminal opened on this Mac's local console "
            + "(Terminal.app or iTerm2 on the logged-in desktop; not over SSH, not from an agent or automation session, not as a background job)."
    )
}

private func parentAndName(of pid: pid_t) -> (pid_t, String)? {
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0, size > 0 else { return nil }
    let ppid = info.kp_eproc.e_ppid
    let name = withUnsafePointer(to: &info.kp_proc.p_comm) { ptr -> String in
        ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN) + 1) { String(cString: $0) }
    }
    return (ppid, name)
}

private func requireNonSSHAncestry(startingAt pid: pid_t, lookup: (pid_t) -> (pid_t, String)?) throws {
    var cur = pid
    var hops = 0
    while cur > 1 && hops < 128 {
        guard let (parent, name) = lookup(cur) else {
            throw consoleRefusal("ssh-ancestor", "cannot inspect ancestor process (pid \(cur))")
        }
        if name.hasPrefix("sshd") {
            throw consoleRefusal("ssh-ancestor", "an ancestor process (pid \(cur), '\(name)') is sshd")
        }
        cur = parent
        hops += 1
    }
    guard cur == 1 else {
        throw consoleRefusal("ssh-ancestor", "process ancestry did not reach PID 1 within 128 hops")
    }
}

private func requireLocalSecuritySession() throws {
    var sid: SecuritySessionId = 0
    var attrs: SessionAttributeBits = []
    let status = SessionGetInfo(callerSecuritySession, &sid, &attrs)
    guard status == errSessionSuccess, attrs.contains(.sessionHasGraphicAccess), !attrs.contains(.sessionIsRemote) else {
        throw consoleRefusal("console-session", "security session is unavailable, lacks graphical access, or is remote")
    }
}

private func requireLocalConsole() throws -> Int32 {
    let env = ProcessInfo.processInfo.environment
    for k in ["SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT"] where env[k] != nil {
        throw consoleRefusal("ssh-env", "\(k) is set, so this looks like an SSH session; Touch ID consent requires physical console presence")
    }
    for k in kAgentSessionEnvMarkers where env[k] != nil {
        throw consoleRefusal("agent-env", "\(k) is set, so this looks like an agent or automation session")
    }
    guard isatty(STDIN_FILENO) == 1 else {
        throw consoleRefusal("stdin-tty", "stdin is not an interactive terminal")
    }
    guard isatty(STDERR_FILENO) == 1 else {
        throw consoleRefusal("stderr-tty", "stderr is not an interactive terminal")
    }
    let ttyFd = open("/dev/tty", O_RDWR | O_CLOEXEC)
    guard ttyFd >= 0 else {
        throw consoleRefusal("controlling-tty", "no controlling /dev/tty (non-interactive or detached session)")
    }
    var ok = false
    defer { if !ok { close(ttyFd) } }
    // /dev/tty is an alias device node (its own st_rdev never equals the real pty/tty device), so identity is established by
    // stdin and stderr both being the CONTROLLING terminal: tcgetpgrp() fails with ENOTTY on any terminal that is not the
    // caller's controlling terminal, and the answers must agree with the /dev/tty one.
    let inPgrp = tcgetpgrp(STDIN_FILENO)
    let errPgrp = tcgetpgrp(STDERR_FILENO)
    guard inPgrp > 0, inPgrp == errPgrp, inPgrp == tcgetpgrp(ttyFd) else {
        throw consoleRefusal("tty-identity", "stdin/stderr are not the controlling terminal of this process (/dev/tty is a different terminal)")
    }
    let fgPgrp = tcgetpgrp(ttyFd)
    guard fgPgrp > 0 && fgPgrp == getpgrp() else {
        throw consoleRefusal("foreground-pgrp", "this process is not in the foreground process group of the terminal")
    }
    // Ancestry: an sshd ancestor means the whole process tree belongs to a remote login, even if the env was scrubbed.
    try requireNonSSHAncestry(startingAt: getppid(), lookup: parentAndName)
    // Login-session check: only a GUI login session that is on the console and unlocked may approve. SSH logins,
    // launchd daemons and detached sessions have no window-server session at all.
    try requireLocalSecuritySession()
    guard let sess = CGSessionCopyCurrentDictionary() as? [String: Any] else {
        throw consoleRefusal("console-session", "no window-server login session (SSH, launchd daemon or detached session)")
    }
    guard (sess["kCGSSessionOnConsoleKey"] as? Bool) == true else {
        throw consoleRefusal("console-session", "this login session is not the active console session")
    }
    if (sess["CGSSessionScreenIsLocked"] as? Bool) == true {
        throw consoleRefusal("console-session", "the screen is locked")
    }
    ok = true
    return ttyFd
}

private func writeAll(_ fd: Int32, _ text: String) throws {
    let bytes = Array(text.utf8)
    var sent = 0
    while sent < bytes.count {
        let n = bytes.withUnsafeBytes { raw in
            write(fd, raw.baseAddress!.advanced(by: sent), bytes.count - sent)
        }
        if n < 0 {
            if errno == EINTR { continue }
            throw SignerError.tty("failed writing to /dev/tty")
        }
        guard n != 0 else {
            throw SignerError.tty("write made no progress on /dev/tty")
        }
        sent += n
    }
}

private func readLineFromFd(_ fd: Int32, maxLen: Int = 256) throws -> String {
    var buf: [UInt8] = []
    var ch: UInt8 = 0
    while buf.count < maxLen {
        let n = read(fd, &ch, 1)
        if n < 0 {
            if errno == EINTR { continue }
            throw SignerError.tty("failed reading confirmation from /dev/tty")
        }
        if n == 0 { break }
        if ch == 0x0a { break }
        if ch != 0x0d { buf.append(ch) }
    }
    return String(decoding: buf, as: UTF8.self)
}

// MARK: - Transaction validation (N2, N6, E4, E10, Design A governance dry run)

private enum TxKind: String {
    case perChange = "per-change"
    case enrollmentActive = "standing-enrollment-active"
    case enrollmentRevoked = "standing-enrollment-revoked"
    case safeguardUpdate = "safeguard-policy-update"

    /// Which subcommand signs this kind: `sign` for per-change records, `sign-governance` for the governance kinds.
    var requiredSubcommand: String { return self == .perChange ? "sign" : "sign-governance" }
    /// `sign` accepts either mode; `sign-governance` requires a `delegated` key.
    var requiredConsentMode: String { return self == .perChange ? "strict-or-delegated" : "delegated" }
}

private struct ValidatedTransaction {
    let kind: TxKind
    let record: [String: JsonValue]   // the unsigned record / document, exactly as validated
    let signingPayload: Data          // exact bytes the Ed25519 signature covers
    let briefingSha256: String?       // "sha256:<hex>" over the canonical briefing (per-change only)
    let host: String
    let signer: String
    let displayText: String
    let confirmPhrase: String
    let touchIdReason: String
}

private let kSafeguardUpdateDomainSep = "tendcf-safeguard-policy-update-v1\n"
private let kSafeguardUpdateKind = "safeguard-policy-update"
private let kOptOutSafeguardCategories: [String] = [
    "destructive_delete_or_overwrite", "mass_blast_radius", "privilege_or_persistence_surface",
]
private let kR9SafeguardCategories: Set<String> = ["destructive_delete_or_overwrite", "privilege_or_persistence_surface"]
// BEGIN GENERATED: r9-disclosure (parity-tested against tools/v11_contract.py SAFEGUARD_R9_DISCLOSURE_TEXT)
private let kR9DisclosureText = "R9 DISCLOSURE: Disabling destructive or privilege/persistence safeguards allows an enrolled covered-signer (AI) key to delete/overwrite files or write startup, shell, hook, or root-equivalent surfaces. Code executed from an earlier approved change runs with full user/root privileges and can alter state, the validator, or trust files outside the approval protocol; later revocation or expiry stops only future approvals, never prior code or data loss."
// END GENERATED: r9-disclosure
private let kDisplayGapCodes: Set<String> = [
    "entry_cap_exceeded", "entry_non_renderable", "readoption_omitted", "readoption_truncated", "diff_lines_cap",
    "diff_bytes_cap", "diff_budget_exhausted", "content_binary", "content_oversized", "content_digest_only",
]
private let kDisplayGapScopes: Set<String> = ["hunks", "initial", "coverage", "readoption", "file", "tree"]
private let kDisplayGapMaxCount: Int64 = 2_147_483_648 // 2**31

private func requireKeys(_ obj: [String: JsonValue], allowed: Set<String>, required: Set<String>, label: String) throws {
    for k in obj.keys where !allowed.contains(k) {
        throw SignerError.policy("\(label) contains disallowed field '\(displayEscape(k, escapeBackslash: true))'")
    }
    for k in required.sorted() where obj[k] == nil {
        throw SignerError.policy("\(label) is missing required field '\(k)'")
    }
}

private func requireString(_ obj: [String: JsonValue], _ key: String, label: String) throws -> String {
    guard let s = obj[key]?.asString else {
        throw SignerError.policy("\(label).\(key) must be a string")
    }
    return s
}

private struct DisplayCompleteness {
    let complete: Bool
    let reasonLines: [String]
}

/// Mirrors v11_contract.DisplayCompleteness.from_doc: exact keys, canonical (sorted, unique), `complete` agrees.
private func parseDisplayCompleteness(_ v: JsonValue?) throws -> DisplayCompleteness {
    guard let obj = v?.asObject, Set(obj.keys) == ["complete", "reasons"] else {
        throw SignerError.policy("N6/E10 refused: briefing v11_briefing.display_completeness must be an object with exactly complete, reasons")
    }
    guard let complete = obj["complete"]?.asBool, let reasons = obj["reasons"]?.asArray else {
        throw SignerError.policy("N6/E10 refused: display_completeness.complete must be a boolean and reasons a list")
    }
    var keys: [String] = []
    var lines: [String] = []
    for r in reasons {
        guard let ro = r.asObject, Set(ro.keys) == ["code", "count", "scope"],
              let code = ro["code"]?.asString, kDisplayGapCodes.contains(code),
              let scope = ro["scope"]?.asString, kDisplayGapScopes.contains(scope),
              let count = ro["count"]?.asInt, count >= 1, count <= kDisplayGapMaxCount else {
            throw SignerError.policy("N6/E10 refused: display_completeness reason is malformed or has an unknown code/scope")
        }
        keys.append(code + "\u{0}" + scope)
        lines.append("\(scope):\(code) x\(count)")
    }
    var seen = Set<String>()
    for k in keys { guard seen.insert(k).inserted else {
        throw SignerError.policy("N6/E10 refused: display_completeness reasons are not unique per (code, scope)")
    } }
    // canonical order is sorted by (code, scope)
    let sortedKeys = keys.sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
    guard sortedKeys == keys else {
        throw SignerError.policy("N6/E10 refused: display_completeness reasons are not in canonical order")
    }
    guard complete == reasons.isEmpty else {
        throw SignerError.policy("N6/E10 refused: display_completeness.complete disagrees with its reasons")
    }
    return DisplayCompleteness(complete: complete, reasonLines: lines)
}

private func banner(_ title: String) -> [String] {
    let bar = String(repeating: "=", count: 72)
    return [bar, "  TENDCF OWNER APPROVAL CEREMONY - \(title)", bar]
}

private func validateTransaction(
    proposalBytes: Data,
    briefingBytes: Data?,
    expectedHost: String,
    expectedSigner: String
) throws -> ValidatedTransaction {
    let (propVal, propCanon) = try parseStrictCanonicalJcs(proposalBytes, label: "proposal")
    guard let prop = propVal.asObject else {
        throw SignerError.policy("proposal root must be a JSON object")
    }
    // E4: dispatch on the record kind. standing-application can never be signed by this helper.
    if prop["record_kind"] == nil, prop["kind"]?.asString == kSafeguardUpdateKind {
        guard briefingBytes == nil else {
            throw SignerError.usage("a safeguard-policy-update takes no --briefing")
        }
        return try validateSafeguardUpdate(prop: prop, propCanon: propCanon, expectedHost: expectedHost, expectedSigner: expectedSigner)
    }
    let recordKind = prop["record_kind"]?.asString ?? ""
    switch recordKind {
    case "per-change":
        guard let briefingBytes = briefingBytes else {
            throw SignerError.usage("a per-change record requires --briefing")
        }
        return try validatePerChange(prop: prop, propCanon: propCanon, briefingBytes: briefingBytes, expectedHost: expectedHost, expectedSigner: expectedSigner)
    case "standing-enrollment":
        guard briefingBytes == nil else {
            throw SignerError.usage("a standing-enrollment record takes no --briefing")
        }
        return try validateEnrollment(prop: prop, propCanon: propCanon, expectedHost: expectedHost, expectedSigner: expectedSigner)
    case "standing-application":
        throw standingApplicationRefusal()
    default:
        throw SignerError.policy("E4 refused: unsupported record kind '\(displayEscape(recordKind, escapeBackslash: true))'")
    }
}

private func validateCommonRecordFields(_ prop: [String: JsonValue], expectedHost: String, expectedSigner: String) throws -> (String, String) {
    guard prop["signature"] == nil else {
        throw SignerError.policy("proposal must be unsigned (must not contain 'signature')")
    }
    guard prop["schema_version"]?.asInt == 11 else {
        throw SignerError.policy("proposal schema_version must be 11")
    }
    guard prop["sig_alg"]?.asString == "ed25519" else {
        throw SignerError.policy("proposal sig_alg must be 'ed25519'")
    }
    let propHost = try validateEd25519KeyId(prop["host"]?.asString ?? "", label: "proposal.host")
    guard propHost == expectedHost else {
        throw SignerError.policy("proposal.host does not match pinned --host")
    }
    let propSigner = try validateEd25519KeyId(prop["signer"]?.asString ?? "", label: "proposal.signer")
    guard propSigner == expectedSigner else {
        throw SignerError.policy("proposal.signer does not match pinned --signer")
    }
    guard propSigner != propHost else {
        throw SignerError.policy("device host key may never be signer")
    }
    return (propHost, propSigner)
}

private func validatePerChange(
    prop: [String: JsonValue],
    propCanon: Data,
    briefingBytes: Data,
    expectedHost: String,
    expectedSigner: String
) throws -> ValidatedTransaction {
    try checkRepertoireAndNfc(.object(prop), path: "$", label: "proposal")
    let (briefVal, briefCanon) = try parseStrictCanonicalJcs(briefingBytes, label: "briefing")
    guard let brief = briefVal.asObject else {
        throw SignerError.policy("briefing root must be a JSON object")
    }
    try requireKeys(
        prop,
        allowed: [
            "schema_version", "record_kind", "host", "signer", "sig_alg",
            "baseline_sha256", "proposed_sha256", "nonce", "approval_seq",
            "briefing_sha256", "verdict", "refused", "ceremony_class",
        ],
        required: ["schema_version", "record_kind", "host", "signer", "sig_alg", "proposed_sha256", "nonce", "approval_seq", "verdict", "ceremony_class"],
        label: "proposal"
    )
    let (propHost, propSigner) = try validateCommonRecordFields(prop, expectedHost: expectedHost, expectedSigner: expectedSigner)

    let proposedSha = try validateSha256Prefixed(prop["proposed_sha256"]?.asString ?? "", label: "proposal.proposed_sha256")
    var baselineSha: String? = nil
    if let bVal = prop["baseline_sha256"] {
        guard let bStr = bVal.asString else {
            throw SignerError.policy("proposal.baseline_sha256 must be a string when present")
        }
        baselineSha = try validateSha256Prefixed(bStr, label: "proposal.baseline_sha256")
    }
    let nonce = try validateNonce(prop["nonce"]?.asString ?? "")
    guard let approvalSeq = prop["approval_seq"]?.asInt, approvalSeq >= 0 && approvalSeq <= kMaxSafeInt else {
        throw SignerError.policy("proposal.approval_seq must be an integer in 0..\(kMaxSafeInt)")
    }
    let verdict = prop["verdict"]?.asString ?? ""
    guard verdict == "accept" || verdict == "reject" || verdict == "withdraw" else {
        throw SignerError.policy("proposal.verdict must be accept, reject, or withdraw")
    }
    var refusedLines: [String] = []
    if verdict == "reject" {
        guard let refArr = prop["refused"]?.asArray, !refArr.isEmpty, refArr.allSatisfy({ $0.asString != nil }) else {
            throw SignerError.policy("verdict 'reject' requires non-empty string array 'refused'")
        }
        refusedLines = refArr.compactMap { $0.asString }.map { "  - " + displayEscape($0, escapeBackslash: true) }
    } else if prop["refused"] != nil {
        throw SignerError.policy("'refused' is only permitted when verdict is 'reject'")
    }
    let ceremonyClass = prop["ceremony_class"]?.asString ?? ""
    guard ceremonyClass == "ordinary" || ceremonyClass == "privileged" || ceremonyClass == "baseline" else {
        throw SignerError.policy("invalid proposal.ceremony_class")
    }

    // N2: briefing_sha256 is `sha256:<hex>` over the canonical briefing bytes. A present value of ANY type must be
    // a well-formed matching hash (a non-string can never be silently skipped); an accept requires it.
    let computedBriefingSha = "sha256:" + sha256Hex(briefCanon)
    var boundBriefingSha: String? = nil
    if let rawBrief = prop["briefing_sha256"] {
        guard let propBriefSha = rawBrief.asString else {
            throw SignerError.policy("N2 refused: proposal.briefing_sha256 must be a string")
        }
        _ = try validateSha256Prefixed(propBriefSha, label: "proposal.briefing_sha256")
        guard propBriefSha == computedBriefingSha else {
            throw SignerError.policy("N2 refused: proposal.briefing_sha256 does not match canonical briefing bytes")
        }
        boundBriefingSha = propBriefSha
    } else if verdict == "accept" {
        throw SignerError.policy("N2 refused: proposal.briefing_sha256 is required on every accept")
    }

    // Cross-check the briefing against the proposal. Briefing text is untrusted display content: it is escaped on
    // output, not rejected for characters (real briefings legitimately contain newlines inside file diffs).
    guard brief["schema_version"]?.asInt == 11 else {
        throw SignerError.policy("briefing.schema_version must be 11")
    }
    guard brief["host"]?.asString == expectedHost else {
        throw SignerError.policy("briefing.host does not match pinned --host")
    }
    guard brief["proposed_sha256"]?.asString == proposedSha else {
        throw SignerError.policy("briefing.proposed_sha256 does not match proposal.proposed_sha256")
    }
    guard brief["ceremony_class"]?.asString == ceremonyClass else {
        throw SignerError.policy("briefing.ceremony_class does not match proposal.ceremony_class")
    }
    let briefBaseline: String?
    switch brief["baseline_sha256"] {
    case .none, .some(.null):
        briefBaseline = nil
    case .some(.string(let s)):
        briefBaseline = try validateSha256Prefixed(s, label: "briefing.baseline_sha256")
    default:
        throw SignerError.policy("briefing.baseline_sha256 must be a sha256 string or null")
    }
    guard briefBaseline == baselineSha else {
        throw SignerError.policy("briefing.baseline_sha256 does not match proposal.baseline_sha256")
    }
    guard let hostId = brief["host_id"]?.asString, isHostId(hostId) else {
        throw SignerError.policy("briefing.host_id is missing or is not a valid host id")
    }
    guard let newVer = brief["new_release_version"]?.asInt, newVer >= 0, newVer <= kMaxSafeInt else {
        throw SignerError.policy("briefing.new_release_version must be a non-negative integer")
    }
    let oldVerLabel: String
    switch brief["old_release_version"] {
    case .some(.null): oldVerLabel = "none"
    case .some(.int(let o)) where o >= 0 && o <= kMaxSafeInt: oldVerLabel = "v\(o)"
    default:
        throw SignerError.policy("briefing.old_release_version must be null or a non-negative integer")
    }
    guard let v11Brief = brief["v11_briefing"]?.asObject else {
        throw SignerError.policy("N6/E10 refused: briefing.v11_briefing is missing")
    }
    let completeness = try parseDisplayCompleteness(v11Brief["display_completeness"])
    guard let truncated = v11Brief["briefing_truncated"]?.asBool else {
        throw SignerError.policy("N6/E10 refused: briefing v11_briefing.briefing_truncated must be a boolean")
    }
    // The device refuses an incomplete display only for accept ("rejecting is always allowed"); so does the helper.
    if verdict == "accept" {
        guard completeness.complete else {
            throw SignerError.policy("N6/E10 refused: accept requires display_completeness.complete == true (gaps: \(completeness.reasonLines.joined(separator: ", ")))")
        }
        guard !truncated else {
            throw SignerError.policy("N6/E10 refused: accept requires briefing_truncated == false")
        }
    }
    guard let summaryArr = brief["summary"]?.asArray, summaryArr.allSatisfy({ $0.asString != nil }) else {
        throw SignerError.policy("briefing.summary must be a list of strings")
    }

    var lines: [String] = banner("per-change \(verdict) (Schema v11 - Touch ID / Secure Enclave)")
    lines.append("Host ID:          \(hostId)")
    lines.append("Host Key:         \(propHost)")
    lines.append("Signer Key:       \(propSigner)")
    lines.append("Release Version:  \(oldVerLabel) -> v\(newVer)")
    lines.append("Verdict:          \(verdict)")
    lines.append("Ceremony Class:   \(ceremonyClass)")
    lines.append("Approval Seq:     \(approvalSeq)")
    lines.append("Device Nonce:     \(nonce)")
    lines.append("Baseline SHA256:  \(baselineSha ?? "<none: first adoption>")")
    lines.append("Proposed SHA256:  \(proposedSha)")
    lines.append("Briefing SHA256:  \(boundBriefingSha ?? "<not bound by this record>")  (computed: \(computedBriefingSha))")
    if completeness.complete && !truncated {
        lines.append("Display Complete: yes (verified by helper)")
    } else {
        lines.append("Display Complete: NO - gaps: \(completeness.reasonLines.isEmpty ? "(truncated flag set)" : completeness.reasonLines.joined(separator: ", "))")
    }
    if verdict == "reject" {
        lines.append("Refused (reasons you are signing):")
        lines.append(contentsOf: refusedLines)
    }
    lines.append(String(repeating: "-", count: 72))
    lines.append("BRIEFING SUMMARY:")
    for item in summaryArr {
        if let s = item.asString { lines.append("  " + displayEscape(s, escapeBackslash: true)) }
    }
    lines.append(String(repeating: "-", count: 72))
    lines.append("FULL CANONICAL BRIEFING (\(briefCanon.count) bytes; non-displayable characters shown as \\u{XXXX}):")
    lines.append(displayEscape(String(decoding: briefCanon, as: UTF8.self), escapeBackslash: false))
    lines.append(String(repeating: "=", count: 72))

    let reason = "tendcf \(verdict) \(hostId) v\(newVer) prop=\(sha256Digits(proposedSha).prefix(12)) nonce=\(nonce.prefix(12)) brief=\(boundBriefingSha.map { String(sha256Digits($0).prefix(12)) } ?? "none")"
    return ValidatedTransaction(
        kind: .perChange,
        record: prop,
        signingPayload: propCanon,
        briefingSha256: boundBriefingSha,
        host: propHost,
        signer: propSigner,
        displayText: lines.joined(separator: "\n") + "\n",
        confirmPhrase: verdict,
        touchIdReason: displayEscape(reason, escapeBackslash: true)
    )
}

private func validateEnrollment(
    prop: [String: JsonValue],
    propCanon: Data,
    expectedHost: String,
    expectedSigner: String
) throws -> ValidatedTransaction {
    try checkRepertoireAndNfc(.object(prop), path: "$", label: "proposal")
    let common: Set<String> = ["schema_version", "record_kind", "host", "signer", "sig_alg", "signature"]
    let revokedKeys = common.union(["grant_id", "generation", "grant_state"])
    let activeKeys = revokedKeys.union(["nonce", "mode", "hold_seconds", "covered_signers", "class", "developer_mode", "not_after"])
    guard let state = prop["grant_state"]?.asString, state == "active" || state == "revoked" else {
        throw SignerError.policy("proposal.grant_state must be 'active' or 'revoked'")
    }
    let isActive = state == "active"
    try requireKeys(
        prop,
        allowed: (isActive ? activeKeys : revokedKeys).subtracting(["signature"]),
        required: ["schema_version", "record_kind", "host", "signer", "sig_alg", "grant_id", "generation", "grant_state"],
        label: "proposal"
    )
    let (propHost, propSigner) = try validateCommonRecordFields(prop, expectedHost: expectedHost, expectedSigner: expectedSigner)
    guard let grantId = prop["grant_id"]?.asString, isGrantId(grantId) else {
        throw SignerError.policy("proposal.grant_id is invalid")
    }
    guard let generation = prop["generation"]?.asInt, generation >= 1, generation <= kMaxSafeInt else {
        throw SignerError.policy("proposal.generation must be an integer in 1..\(kMaxSafeInt)")
    }

    var lines: [String]
    let reason: String
    let phrase: String
    let hostPrefix = propHost.dropFirst("ed25519:".count).prefix(12)
    if !isActive {
        lines = banner("REVOKE standing enrollment (owner-authenticated governance)")
        lines.append("Host Key:         \(propHost)")
        lines.append("Signer Key:       \(propSigner)  (you, the owner)")
        lines.append("Grant ID:         \(grantId)")
        lines.append("Generation:       \(generation)")
        lines.append("Effect:           revokes grant '\(grantId)' generation \(generation); the covered signers lose this standing authority")
        reason = "tendcf revoke \(grantId) gen=\(generation) host=\(hostPrefix)"
        phrase = "revoke"
    } else {
        let nonce = try validateNonce(prop["nonce"]?.asString ?? "", label: "enrollment nonce")
        guard let mode = prop["mode"]?.asString,
              ["standing-approval", "hold-window", "wait-for-user", "standing-refusal"].contains(mode) else {
            throw SignerError.policy("proposal.mode is invalid")
        }
        var holdSeconds: Int64? = nil
        if mode == "hold-window" {
            guard let hs = prop["hold_seconds"]?.asInt, hs >= 1, hs <= kMaxSafeInt else {
                throw SignerError.policy("hold-window requires hold_seconds in 1..\(kMaxSafeInt)")
            }
            holdSeconds = hs
        } else if prop["hold_seconds"] != nil {
            throw SignerError.policy("hold_seconds is only allowed for mode hold-window")
        }
        guard let coveredArr = prop["covered_signers"]?.asArray, !coveredArr.isEmpty else {
            throw SignerError.policy("covered_signers must be a non-empty list of key ids")
        }
        var covered: [String] = []
        for c in coveredArr {
            guard let s = c.asString else { throw SignerError.policy("covered_signers entries must be key id strings") }
            covered.append(try validateEd25519KeyId(s, label: "covered_signers entry"))
        }
        guard Set(covered).count == covered.count else {
            throw SignerError.policy("covered_signers must not contain duplicates")
        }
        guard covered == covered.sorted(by: { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }) else {
            throw SignerError.policy("covered_signers must be in ascending byte order")
        }
        // Never sign as the AI covered-signer: the owner key can be neither a covered signer nor the host key.
        guard !covered.contains(propSigner) else {
            throw SignerError.policy("the owner signer key may not appear in covered_signers (the helper never signs as the AI covered-signer)")
        }
        guard !covered.contains(propHost) else {
            throw SignerError.policy("the device host key may not appear in covered_signers")
        }
        guard let grantClass = prop["class"]?.asString, ["ordinary", "privileged", "baseline"].contains(grantClass) else {
            throw SignerError.policy("proposal.class is invalid")
        }
        guard let devMode = prop["developer_mode"]?.asBool else {
            throw SignerError.policy("proposal.developer_mode must be a boolean")
        }
        if devMode && grantClass != "ordinary" {
            throw SignerError.policy("developer_mode: true is permitted only for class 'ordinary' (R6)")
        }
        let needsNotAfter = mode == "standing-approval" || mode == "hold-window" || devMode
        var notAfter: String? = nil
        if let na = prop["not_after"] {
            guard let s = na.asString, isStrictUtcTimestamp(s) else {
                throw SignerError.policy("not_after must be a strict YYYY-MM-DDTHH:MM:SSZ UTC timestamp")
            }
            notAfter = s
        } else if needsNotAfter {
            throw SignerError.policy("not_after is required for standing-approval, hold-window and developer_mode")
        }
        lines = banner("ENROLL covered signer(s) (owner-authenticated governance, Design A)")
        lines.append("Host Key:         \(propHost)")
        lines.append("Signer Key:       \(propSigner)  (you, the owner)")
        lines.append("Grant ID:         \(grantId)")
        lines.append("Generation:       \(generation)")
        lines.append("Enrollment Nonce: \(nonce)")
        lines.append("Mode:             \(mode)\(holdSeconds.map { " (hold \($0) s)" } ?? "")")
        lines.append("Class:            \(grantClass)")
        lines.append("Developer Mode:   \(devMode)")
        lines.append("Not After:        \(notAfter ?? "<none>")")
        lines.append("Covered signers:")
        for c in covered { lines.append("  - \(c)") }
        let scope = "covered \(grantClass) changes on this host"
        let effect: String
        if let holdSeconds = holdSeconds {
            effect = "shows \(scope) and applies them after \(holdSeconds) s unless the owner refuses first"
        } else if mode == "standing-approval" {
            effect = "applies \(scope) without a per-change yes"
        } else if mode == "wait-for-user" {
            effect = "holds \(scope) until the owner answers per change"
        } else {
            // The only remaining validated mode is standing-refusal.
            effect = "refuses \(scope)"
        }
        lines.append("Effect:           \(effect) while this grant is active")
        lines.append("Governance, R1/R7 changes and safeguard settings stay owner-authenticated on the approval path.")
        lines.append("R9 DISCLOSURE: A standing grant delegates root-equivalent authority to its covered signers. Revocation or expiry stops future applications and pending holds. Already applied changes survive revocation or expiry.")
        reason = "tendcf enroll \(grantId) gen=\(generation) host=\(hostPrefix) nonce=\(nonce.prefix(12))"
        phrase = "enroll"
    }
    lines.append(String(repeating: "-", count: 72))
    lines.append("FULL CANONICAL RECORD TO BE SIGNED (\(propCanon.count) bytes; non-displayable characters shown as \\u{XXXX}):")
    lines.append(displayEscape(String(decoding: propCanon, as: UTF8.self), escapeBackslash: false))
    lines.append(String(repeating: "=", count: 72))
    return ValidatedTransaction(
        kind: isActive ? .enrollmentActive : .enrollmentRevoked,
        record: prop,
        signingPayload: propCanon,
        briefingSha256: nil,
        host: propHost,
        signer: propSigner,
        displayText: lines.joined(separator: "\n") + "\n",
        confirmPhrase: phrase,
        touchIdReason: displayEscape(reason, escapeBackslash: true)
    )
}

private func validateSafeguardUpdate(
    prop: [String: JsonValue],
    propCanon: Data,
    expectedHost: String,
    expectedSigner: String
) throws -> ValidatedTransaction {
    guard propCanon.count >= 2 && propCanon.count <= kSafeguardUpdateMaxBytes else {
        throw SignerError.policy("safeguard policy update must be 2..\(kSafeguardUpdateMaxBytes) bytes")
    }
    // The device signs/verifies json.dumps(sort_keys, ensure_ascii=False); that equals RFC 8785 only for ASCII, so
    // every byte of this document must be ASCII (all fields below are further pinned to ASCII grammars).
    guard propCanon.allSatisfy({ $0 >= 0x20 && $0 <= 0x7e }) else {
        throw SignerError.policy("safeguard policy update must be printable ASCII only")
    }
    try requireKeys(
        prop,
        allowed: ["host", "host_id", "issued_at", "kind", "nonce", "safeguard_policy", "sig_alg", "signer", "r9_disclosure_sha256"],
        required: ["host", "host_id", "issued_at", "kind", "nonce", "safeguard_policy", "sig_alg", "signer"],
        label: "safeguard update"
    )
    guard prop["sig_alg"]?.asString == "ed25519" else {
        throw SignerError.policy("safeguard update sig_alg must be 'ed25519'")
    }
    let host = try validateEd25519KeyId(prop["host"]?.asString ?? "", label: "safeguard update host")
    guard host == expectedHost else {
        throw SignerError.policy("safeguard update host does not match pinned --host")
    }
    let signer = try validateEd25519KeyId(prop["signer"]?.asString ?? "", label: "safeguard update signer")
    guard signer == expectedSigner else {
        throw SignerError.policy("safeguard update signer does not match pinned --signer")
    }
    guard signer != host else {
        throw SignerError.policy("device host key may never sign safeguard policy governance updates")
    }
    guard let hostId = prop["host_id"]?.asString, isHostId(hostId) else {
        throw SignerError.policy("safeguard update host_id is invalid")
    }
    guard let nonce = prop["nonce"]?.asString, isLowerHex(nonce, length: 64) else {
        throw SignerError.policy("safeguard update nonce must be 64 lowercase hex characters")
    }
    guard let issuedAt = prop["issued_at"]?.asString, isStrictUtcTimestamp(issuedAt) else {
        throw SignerError.policy("safeguard update issued_at must be a strict YYYY-MM-DDTHH:MM:SSZ UTC timestamp")
    }
    // SafeguardPolicy.from_doc
    guard let pol = prop["safeguard_policy"]?.asObject,
          Set(pol.keys) == ["disabled_categories", "max_changed_domains", "max_changed_entries", "r9_disclosure_acknowledged"] else {
        throw SignerError.policy("safeguard_policy must be an object with exactly disabled_categories, max_changed_domains, max_changed_entries, r9_disclosure_acknowledged")
    }
    guard (try jcsSerialize(.object(pol))).utf8.count <= kSafeguardPolicyMaxBytes else {
        throw SignerError.policy("canonical safeguard_policy exceeds \(kSafeguardPolicyMaxBytes) bytes")
    }
    guard let disabledArr = pol["disabled_categories"]?.asArray else {
        throw SignerError.policy("disabled_categories must be a JSON array of strings")
    }
    var disabled: [String] = []
    for d in disabledArr {
        guard let s = d.asString else { throw SignerError.policy("disabled_categories must be a JSON array of strings") }
        guard kOptOutSafeguardCategories.contains(s) else {
            throw SignerError.policy("safeguard category '\(displayEscape(s, escapeBackslash: true))' cannot be disabled (trust_or_policy_boundary is a permanent floor; others are unknown)")
        }
        disabled.append(s)
    }
    guard disabled == Array(Set(disabled)).sorted(by: { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }) else {
        throw SignerError.policy("disabled_categories must be sorted and unique")
    }
    guard let maxEntries = pol["max_changed_entries"]?.asInt, maxEntries >= 1, maxEntries <= 1000 else {
        throw SignerError.policy("max_changed_entries must be an integer in 1..1000")
    }
    guard let maxDomains = pol["max_changed_domains"]?.asInt, maxDomains >= 1, maxDomains <= 64 else {
        throw SignerError.policy("max_changed_domains must be an integer in 1..64")
    }
    guard let ack = pol["r9_disclosure_acknowledged"]?.asBool else {
        throw SignerError.policy("r9_disclosure_acknowledged must be a JSON boolean")
    }
    let r9Disabled = disabled.contains { kR9SafeguardCategories.contains($0) }
    guard ack == r9Disabled else {
        throw SignerError.policy("r9_disclosure_acknowledged must be true exactly when a destructive or privilege/persistence safeguard is disabled")
    }
    let r9Sha = sha256Hex(Data(kR9DisclosureText.utf8))
    if r9Disabled {
        guard prop["r9_disclosure_sha256"]?.asString == r9Sha else {
            throw SignerError.policy("disabling destructive or privilege/persistence safeguards requires r9_disclosure_sha256 matching the exact R9 disclosure text")
        }
    } else if prop["r9_disclosure_sha256"] != nil {
        throw SignerError.policy("r9_disclosure_sha256 must be omitted when no R9 safeguard category is disabled")
    }

    var lines = banner("SafeguardPolicy update (owner-authenticated governance, Design A)")
    lines.append("Host ID:          \(hostId)")
    lines.append("Host Key:         \(host)")
    lines.append("Signer Key:       \(signer)  (you, the owner)")
    lines.append("Issued At:        \(issuedAt)")
    lines.append("Update Nonce:     \(nonce)")
    lines.append("Safeguards that stay ON: trust_or_policy_boundary (permanent floor)\(kOptOutSafeguardCategories.filter { !disabled.contains($0) }.map { ", " + $0 }.joined())")
    if disabled.isEmpty {
        lines.append("Safeguards turned OFF:   none (all default safeguards enforced)")
    } else {
        lines.append("Safeguards turned OFF:   \(disabled.joined(separator: ", "))")
    }
    lines.append("Max changed entries per delegated change: \(maxEntries)")
    lines.append("Max changed domains per delegated change: \(maxDomains)")
    if r9Disabled {
        lines.append("R9 disclosure you are acknowledging (sha256 \(r9Sha)):")
        lines.append("  \(kR9DisclosureText)")
    }
    lines.append(String(repeating: "-", count: 72))
    lines.append("FULL CANONICAL DOCUMENT TO BE SIGNED (\(propCanon.count) bytes, signed under domain separator tendcf-safeguard-policy-update-v1):")
    lines.append(String(decoding: propCanon, as: UTF8.self))
    lines.append(String(repeating: "=", count: 72))
    // Validated ASCII host ID, nonce and bounded policy values keep this below 384 bytes, even with every opt-out.
    let disabledSummary = disabled.isEmpty ? "all-on" : "off=" + disabled.joined(separator: ",")
    let policySummary = "\(disabledSummary) max_entries=\(maxEntries) max_domains=\(maxDomains)"
    let disclosure = r9Disabled ? " r9_disclosure_sha256=\(r9Sha)" : ""
    return ValidatedTransaction(
        kind: .safeguardUpdate,
        record: prop,
        signingPayload: Data(kSafeguardUpdateDomainSep.utf8) + propCanon,
        briefingSha256: nil,
        host: host,
        signer: signer,
        displayText: lines.joined(separator: "\n") + "\n",
        confirmPhrase: "safeguards",
        touchIdReason: "tendcf safeguards \(hostId) nonce=\(nonce.prefix(12)) \(policySummary)\(disclosure)"
    )
}

private func assembleSignedRecord(_ record: [String: JsonValue], signature: String) throws -> Data {
    var signedObj = record
    signedObj["signature"] = .string(signature)
    return Data((try jcsSerialize(.object(signedObj))).utf8)
}

// MARK: - Subcommands

private func cmdInit(blobPath: String, hostKeyRaw: String, consentMode: ConsentMode) throws {
    let hostKey = try validateEd25519KeyId(hostKeyRaw, label: "--host")
    guard SecureEnclave.isAvailable else {
        throw SignerError.crypto("Secure Enclave is not available on this host")
    }
    var acErr: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .biometryCurrentSet],
        &acErr
    ) else {
        let msg = acErr?.takeRetainedValue().localizedDescription ?? "unknown"
        throw SignerError.crypto("SecAccessControlCreateWithFlags failed: \(msg)")
    }

    let sePriv = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
    let ephPriv = P256.KeyAgreement.PrivateKey()

    // The Ed25519 seed is generated straight into the fixed wipe-on-signal buffer and never copied into a Swift
    // array or Data. CryptoKit's own key objects keep internal copies the helper cannot wipe (see README).
    defer { wipeSecretBuf() }
    guard SecRandomCopyBytes(kSecRandomDefault, 32, gSecretBuf) == errSecSuccess else {
        throw SignerError.crypto("SecRandomCopyBytes failed for Ed25519 seed")
    }
    let edPriv = try Curve25519.Signing.PrivateKey(rawRepresentation: UnsafeRawBufferPointer(start: gSecretBuf, count: 32))
    let derivedKeyId = "ed25519:\(hexEncode(edPriv.publicKey.rawRepresentation))"

    var saltBytes = [UInt8](repeating: 0, count: 32)
    guard SecRandomCopyBytes(kSecRandomDefault, saltBytes.count, &saltBytes) == errSecSuccess else {
        throw SignerError.crypto("SecRandomCopyBytes failed for HKDF salt")
    }
    let salt = Data(saltBytes)
    let sePubData = sePriv.publicKey.x963Representation
    let ephPubData = ephPriv.publicKey.x963Representation
    let envStub = KeyEnvelope(
        consentMode: consentMode,
        host: hostKey,
        keyId: derivedKeyId,
        sePubX963: sePubData,
        sePrivBlob: sePriv.dataRepresentation,
        ephPubX963: ephPubData,
        salt: salt,
        sealedCombined: Data()
    )
    let info = envStub.aadAndInfo()
    let shared = try ephPriv.sharedSecretFromKeyAgreement(with: sePriv.publicKey)
    let symKey = shared.hkdfDerivedSymmetricKey(
        using: SHA256.self,
        salt: salt,
        sharedInfo: info,
        outputByteCount: 32
    )
    let seedView = Data(bytesNoCopy: gSecretBuf, count: 32, deallocator: .none)
    let sealed = try AES.GCM.seal(seedView, using: symKey, authenticating: info)
    wipeSecretBuf()
    guard let combined = sealed.combined else {
        throw SignerError.crypto("AES-GCM combined representation unavailable")
    }
    let finalEnv = KeyEnvelope(
        consentMode: consentMode,
        host: hostKey,
        keyId: derivedKeyId,
        sePubX963: sePubData,
        sePrivBlob: sePriv.dataRepresentation,
        ephPubX963: ephPubData,
        salt: salt,
        sealedCombined: combined
    )
    let outJson = try finalEnv.toCanonicalJson()
    try writeFileAtomic0600(blobPath, data: outJson, allowOverwrite: false, label: "owner key blob")

    let report: JsonValue = .object([
        "blob_path": .string(blobPath),
        "consent_mode": .string(consentMode.rawValue),
        "host": .string(hostKey),
        "key_id": .string(derivedKeyId),
        "status": .string("initialized"),
    ])
    print(try jcsSerialize(report))
}

private func cmdVerifyBlob(blobPath: String, hostKeyRaw: String) throws {
    let hostKey = try validateEd25519KeyId(hostKeyRaw, label: "--host")
    let raw = try readRegularFileNoFollow(blobPath, label: "key blob", requirePrivate: true)
    let env = try KeyEnvelope.parse(raw, expectedHost: hostKey)
    _ = try P256.KeyAgreement.PublicKey(x963Representation: env.sePubX963)
    _ = try P256.KeyAgreement.PublicKey(x963Representation: env.ephPubX963)
    try requireNoninteractiveSeAgreementRefusal(env)
    let report: JsonValue = .object([
        "consent_mode": .string(env.consentMode.rawValue),
        "host": .string(env.host),
        "key_id": .string(env.keyId),
        "se_blob_bytes": .int(Int64(env.sePrivBlob.count)),
        "se_noninteractive_agreement_refused": .bool(true),
        "status": .string("valid"),
    ])
    print(try jcsSerialize(report))
}

private func cmdCheckTransaction(hostKeyRaw: String, signerKeyRaw: String, proposalPath: String, briefingPath: String?) throws {
    let hostKey = try validateEd25519KeyId(hostKeyRaw, label: "--host")
    let signerKey = try validateEd25519KeyId(signerKeyRaw, label: "--signer")
    let proposalBytes = try readRegularFileNoFollow(proposalPath, label: "proposal")
    let briefingBytes = try briefingPath.map { try readRegularFileNoFollow($0, label: "briefing") }
    let tx = try validateTransaction(
        proposalBytes: proposalBytes,
        briefingBytes: briefingBytes,
        expectedHost: hostKey,
        expectedSigner: signerKey
    )
    let placeholderRecord = try assembleSignedRecord(tx.record, signature: kPlaceholderSignature)
    var out: [String: JsonValue] = [
        "confirm_phrase": .string(tx.confirmPhrase),
        "display_text": .string(tx.displayText),
        "kind": .string(tx.kind.rawValue),
        "placeholder_signature": .string(kPlaceholderSignature),
        "required_consent_mode": .string(tx.kind.requiredConsentMode),
        "required_subcommand": .string(tx.kind.requiredSubcommand),
        "sign_permitted": .bool(true),
        "signed_record_with_placeholder_signature": .string(String(decoding: placeholderRecord, as: UTF8.self)),
        "signing_payload_hex": .string(hexEncode(tx.signingPayload)),
        "touch_id_reason": .string(tx.touchIdReason),
    ]
    out["briefing_sha256"] = tx.briefingSha256.map { .string($0) } ?? .null
    print(try jcsSerialize(.object(out)))
}

private func standingApplicationRefusal() -> SignerError {
    return SignerError.policy("E4 refused: 'standing-application' records are never signed by the owner helper (they are produced by the enrolled covered-signer under its grant)")
}

private enum RecordClass {
    case perChange
    case governance
}

/// Classifies a proposal by `record_kind` (or the safeguard update's `kind`) without validating the rest, so each signing
/// subcommand can refuse the wrong class before any other work. `standing-application` is refused here for every caller.
private func classifyRecord(_ proposalBytes: Data) throws -> RecordClass {
    let (propVal, _) = try parseStrictCanonicalJcs(proposalBytes, label: "proposal")
    guard let prop = propVal.asObject else {
        throw SignerError.policy("proposal root must be a JSON object")
    }
    if prop["record_kind"] == nil, prop["kind"]?.asString == kSafeguardUpdateKind {
        return .governance
    }
    let recordKind = prop["record_kind"]?.asString ?? ""
    switch recordKind {
    case "per-change":
        return .perChange
    case "standing-enrollment":
        return .governance
    case "standing-application":
        throw standingApplicationRefusal()
    default:
        throw SignerError.policy("E4 refused: unsupported record kind '\(displayEscape(recordKind, escapeBackslash: true))'")
    }
}

/// Steps shared by both signing subcommands, run only after the blob and the transaction validated: console check,
/// escaped complete display + typed confirmation, biometry-gated SE proof, Touch ID, unwrap, sign, self-verify, atomic
/// no-clobber write. Returns nothing; the caller prints its own report.
private func runSigningCeremony(env: KeyEnvelope, tx: ValidatedTransaction, signerKey: String, outPath: String) throws {
    // 2. Enforce owner-attended foreground console TTY (refuse piped/background/SSH/agent sessions)
    let ttyFd = try requireLocalConsole()
    defer { close(ttyFd) }

    guard SecureEnclave.isAvailable else {
        throw SignerError.crypto("Secure Enclave is not available on this host")
    }

    // 3. Render the complete briefing to /dev/tty, discard type-ahead, and require the owner to type the verdict.
    try writeAll(ttyFd, tx.displayText)
    guard tcflush(ttyFd, TCIFLUSH) == 0 else {
        throw SignerError.tty("could not discard terminal type-ahead (tcflush): \(String(cString: strerror(errno)))")
    }
    try writeAll(ttyFd, "Type '\(tx.confirmPhrase)' and press Enter to proceed to Touch ID (anything else aborts): ")
    let answer = try readLineFromFd(ttyFd).trimmingCharacters(in: .whitespacesAndNewlines)
    guard answer == tx.confirmPhrase else {
        throw SignerError.policy("aborted by owner at TTY confirmation prompt")
    }

    // 4. Require the pinned SE key to report that key agreement needs interaction before requesting Touch ID.
    try requireNoninteractiveSeAgreementRefusal(env)
    let ctx = LAContext()
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    ctx.localizedFallbackTitle = ""
    ctx.interactionNotAllowed = false
    var bioErr: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioErr) else {
        throw SignerError.crypto("Touch ID unavailable: \(bioErr?.localizedDescription ?? "unknown")")
    }
    guard ctx.biometryType == .touchID else {
        throw SignerError.crypto("refused: biometryType is not Touch ID")
    }
    ctx.localizedReason = tx.touchIdReason

    // 5. Unwrap the Ed25519 seed via the SE .biometryCurrentSet key agreement and sign the exact canonical bytes.
    let ephPub = try P256.KeyAgreement.PublicKey(x963Representation: env.ephPubX963)
    let sePriv = try SecureEnclave.P256.KeyAgreement.PrivateKey(
        dataRepresentation: env.sePrivBlob,
        authenticationContext: ctx
    )
    guard sePriv.publicKey.x963Representation == env.sePubX963 else {
        throw SignerError.crypto("SE public key mismatch against key blob")
    }
    let shared = try sePriv.sharedSecretFromKeyAgreement(with: ephPub)
    let info = env.aadAndInfo()
    let symKey = shared.hkdfDerivedSymmetricKey(
        using: SHA256.self,
        salt: env.salt,
        sharedInfo: info,
        outputByteCount: 32
    )
    let sealedBox = try AES.GCM.SealedBox(combined: env.sealedCombined)
    var seedData = try AES.GCM.open(sealedBox, using: symKey, authenticating: info)
    // Move the seed into the fixed wipe-on-signal buffer and wipe the Data copy IMMEDIATELY, before any check can throw.
    defer { wipeSecretBuf() }
    let seedLenOk = seedData.count == 32
    if seedLenOk {
        seedData.withUnsafeBytes { src in
            gSecretBuf.copyMemory(from: src.baseAddress!, byteCount: 32)
        }
    }
    seedData.withUnsafeMutableBytes { wipeBytes($0.baseAddress, $0.count) }
    guard seedLenOk else {
        throw SignerError.crypto("unwrapped Ed25519 seed has invalid length")
    }
    let edPriv = try Curve25519.Signing.PrivateKey(rawRepresentation: UnsafeRawBufferPointer(start: gSecretBuf, count: 32))
    wipeSecretBuf() // CryptoKit now owns its copy; the helper's copy is gone before signing
    let actualKeyId = "ed25519:\(hexEncode(edPriv.publicKey.rawRepresentation))"
    guard actualKeyId == env.keyId && actualKeyId == signerKey else {
        throw SignerError.crypto("unwrapped Ed25519 public key mismatch against enrolled pin")
    }
    let signature = try edPriv.signature(for: tx.signingPayload)
    guard edPriv.publicKey.isValidSignature(signature, for: tx.signingPayload) else {
        throw SignerError.crypto("self-verification of Ed25519 signature failed")
    }
    let sigStr = "ed25519-sig:\(hexEncode(signature))"

    let signedJson = try assembleSignedRecord(tx.record, signature: sigStr)
    try writeFileAtomic0600(outPath, data: signedJson, allowOverwrite: false, label: "signed approval record")
}

private func cmdSign(
    blobPath: String,
    hostKeyRaw: String,
    signerKeyRaw: String,
    proposalPath: String,
    briefingPath: String?,
    outPath: String
) throws {
    let hostKey = try validateEd25519KeyId(hostKeyRaw, label: "--host")
    let signerKey = try validateEd25519KeyId(signerKeyRaw, label: "--signer")

    // Validate inputs fail-closed BEFORE opening the TTY or touching the Secure Enclave. A strict or a delegated key may
    // sign per-change records; governance records are only signed by `sign-governance` with a delegated key.
    let blobBytes = try readRegularFileNoFollow(blobPath, label: "key blob", requirePrivate: true)
    let env = try KeyEnvelope.parse(blobBytes, expectedHost: hostKey)
    guard env.keyId == signerKey else {
        throw SignerError.policy("key blob key_id does not match --signer")
    }
    let proposalBytes = try readRegularFileNoFollow(proposalPath, label: "proposal")
    guard try classifyRecord(proposalBytes) == .perChange else {
        throw SignerError.policy("'sign' signs per-change approval records only; governance records (standing-enrollment, safeguard-policy-update) are signed by 'sign-governance' with a key created by 'init --consent-mode delegated' (a strict key refuses them)")
    }
    let briefingBytes = try briefingPath.map { try readRegularFileNoFollow($0, label: "briefing") }
    let tx = try validateTransaction(
        proposalBytes: proposalBytes,
        briefingBytes: briefingBytes,
        expectedHost: hostKey,
        expectedSigner: signerKey
    )
    try runSigningCeremony(env: env, tx: tx, signerKey: signerKey, outPath: outPath)

    let report: JsonValue = .object([
        "briefing_sha256": tx.briefingSha256.map { .string($0) } ?? .null,
        "out_path": .string(outPath),
        "proposed_sha256": tx.record["proposed_sha256"] ?? .null,
        "signer": .string(signerKey),
        "status": .string("signed"),
        "verdict": tx.record["verdict"] ?? .null,
    ])
    print(try jcsSerialize(report))
}

private func cmdSignGovernance(
    blobPath: String,
    hostKeyRaw: String,
    signerKeyRaw: String,
    proposalPath: String,
    outPath: String
) throws {
    let hostKey = try validateEd25519KeyId(hostKeyRaw, label: "--host")
    let signerKey = try validateEd25519KeyId(signerKeyRaw, label: "--signer")

    let blobBytes = try readRegularFileNoFollow(blobPath, label: "key blob", requirePrivate: true)
    let env = try KeyEnvelope.parse(blobBytes, expectedHost: hostKey)
    guard env.keyId == signerKey else {
        throw SignerError.policy("key blob key_id does not match --signer")
    }
    guard env.consentMode == .delegated else {
        throw SignerError.policy("refused: this key was created with consent mode 'strict', and a strict owner key cannot sign governance records; Design A governance requires enrolling a new owner key with 'init --consent-mode delegated'")
    }
    let proposalBytes = try readRegularFileNoFollow(proposalPath, label: "proposal")
    guard try classifyRecord(proposalBytes) == .governance else {
        throw SignerError.policy("'sign-governance' signs governance records only (standing-enrollment active/revoked, safeguard-policy-update); per-change approvals are signed by 'sign'")
    }
    let tx = try validateTransaction(
        proposalBytes: proposalBytes,
        briefingBytes: nil,
        expectedHost: hostKey,
        expectedSigner: signerKey
    )
    try runSigningCeremony(env: env, tx: tx, signerKey: signerKey, outPath: outPath)

    var out: [String: JsonValue] = [
        "kind": .string(tx.kind.rawValue),
        "out_path": .string(outPath),
        "signer": .string(signerKey),
        "status": .string("signed"),
    ]
    for k in ["grant_id", "grant_state", "generation", "nonce", "host_id"] {
        if let v = tx.record[k] { out[k] = v }
    }
    print(try jcsSerialize(.object(out)))
}

// MARK: - CLI argument parsing

private func parseFlagMap(_ args: [String]) throws -> [String: String] {
    var map: [String: String] = [:]
    var i = 0
    while i < args.count {
        let flag = args[i]
        guard flag.hasPrefix("--"), i + 1 < args.count else {
            throw SignerError.usage("expected --flag VALUE near '\(flag)'")
        }
        if map[flag] != nil {
            throw SignerError.usage("duplicate flag '\(flag)'")
        }
        map[flag] = args[i + 1]
        i += 2
    }
    return map
}

private func requireFlag(_ map: [String: String], _ name: String) throws -> String {
    guard let v = map[name], !v.isEmpty else {
        throw SignerError.usage("missing required flag \(name)")
    }
    return v
}

private func runMain() throws {
    try installHardeningGuards()
    let args = Array(CommandLine.arguments.dropFirst())
    guard let sub = args.first else {
        throw SignerError.usage("subcommand required: init | verify-blob | check-transaction | sign | sign-governance")
    }
    let rest = Array(args.dropFirst())
    switch sub {
    case "init":
        let flags = try parseFlagMap(rest)
        guard Set(flags.keys) == ["--blob", "--host", "--consent-mode"] else {
            throw SignerError.usage("init accepts strictly --blob PATH --host ed25519:<hex> --consent-mode strict|delegated")
        }
        guard let mode = ConsentMode(rawValue: try requireFlag(flags, "--consent-mode")) else {
            throw SignerError.usage("--consent-mode must be exactly 'strict' or 'delegated'")
        }
        try cmdInit(
            blobPath: try requireFlag(flags, "--blob"),
            hostKeyRaw: try requireFlag(flags, "--host"),
            consentMode: mode
        )
    case "verify-blob":
        let flags = try parseFlagMap(rest)
        guard Set(flags.keys) == ["--blob", "--host"] else {
            throw SignerError.usage("verify-blob accepts strictly --blob PATH --host ed25519:<hex>")
        }
        try cmdVerifyBlob(
            blobPath: try requireFlag(flags, "--blob"),
            hostKeyRaw: try requireFlag(flags, "--host")
        )
    case "check-transaction":
        let flags = try parseFlagMap(rest)
        guard Set(flags.keys).isSubset(of: ["--host", "--signer", "--proposal", "--briefing"]),
              flags["--host"] != nil, flags["--signer"] != nil, flags["--proposal"] != nil else {
            throw SignerError.usage("check-transaction accepts --host --signer --proposal [--briefing]")
        }
        try cmdCheckTransaction(
            hostKeyRaw: try requireFlag(flags, "--host"),
            signerKeyRaw: try requireFlag(flags, "--signer"),
            proposalPath: try requireFlag(flags, "--proposal"),
            briefingPath: flags["--briefing"]
        )
    case "sign":
        let flags = try parseFlagMap(rest)
        guard Set(flags.keys).isSubset(of: ["--blob", "--host", "--signer", "--proposal", "--briefing", "--out"]),
              flags["--blob"] != nil, flags["--host"] != nil, flags["--signer"] != nil,
              flags["--proposal"] != nil, flags["--out"] != nil else {
            throw SignerError.usage("sign accepts --blob --host --signer --proposal --out [--briefing] (--briefing is required for per-change records)")
        }
        try cmdSign(
            blobPath: try requireFlag(flags, "--blob"),
            hostKeyRaw: try requireFlag(flags, "--host"),
            signerKeyRaw: try requireFlag(flags, "--signer"),
            proposalPath: try requireFlag(flags, "--proposal"),
            briefingPath: flags["--briefing"],
            outPath: try requireFlag(flags, "--out")
        )
    case "sign-governance":
        let flags = try parseFlagMap(rest)
        guard Set(flags.keys) == ["--blob", "--host", "--signer", "--proposal", "--out"] else {
            throw SignerError.usage("sign-governance accepts strictly --blob --host --signer --proposal --out (governance records take no --briefing)")
        }
        try cmdSignGovernance(
            blobPath: try requireFlag(flags, "--blob"),
            hostKeyRaw: try requireFlag(flags, "--host"),
            signerKeyRaw: try requireFlag(flags, "--signer"),
            proposalPath: try requireFlag(flags, "--proposal"),
            outPath: try requireFlag(flags, "--out")
        )
    default:
        throw SignerError.usage("unknown subcommand '\(displayEscape(sub, escapeBackslash: true))' (expected: init | verify-blob | check-transaction | sign | sign-governance)")
    }
}

do {
    try runMain()
} catch let err as SignerError {
    FileHandle.standardError.write(Data((err.description + "\n").utf8))
    exit(err.exitCode)
} catch {
    FileHandle.standardError.write(Data(("ERROR: \(error.localizedDescription)\n").utf8))
    exit(1)
}
