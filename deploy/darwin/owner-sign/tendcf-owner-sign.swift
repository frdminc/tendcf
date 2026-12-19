// tendcf-owner-sign — Hardened one-shot macOS Touch ID / Secure Enclave Ed25519 owner signer
// Implements map §12 Ruling A Branch A1 (N2, N3, N6, E4, E5, E10, H1, H2) for Schema v11.
// License: GPL-3.0-or-later (see repository LICENSE).

import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

private let kBlobFormatVersion: Int64 = 1
private let kBlobPurpose = "tendcf-v11-owner-ed25519-se-wrap"
private let kMaxInputBytes = 16 * 1024 * 1024 // 16 MiB hard cap
private let kMaxJsonDepth = 64
private let kMaxSafeInt: Int64 = 9_007_199_254_740_991 // 2^53 - 1 (RFC 8785)

// MARK: - Signal-safe secret buffer wiping

private var gActiveSecretPtr: UnsafeMutableRawPointer? = nil
private var gActiveSecretLen: Int = 0

private func wipeBytes(_ ptr: UnsafeMutableRawPointer?, _ len: Int) {
    guard let p = ptr, len > 0 else { return }
    _ = memset_s(p, len, 0, len)
}

private func wipeActiveSecretsAndExit(_ sig: Int32) {
    wipeBytes(gActiveSecretPtr, gActiveSecretLen)
    gActiveSecretPtr = nil
    gActiveSecretLen = 0
    _exit(128 + sig)
}

private func installHardeningGuards() throws {
    var rl = rlimit(rlim_cur: 0, rlim_max: 0)
    if setrlimit(RLIMIT_CORE, &rl) != 0 {
        throw SignerError.hardening("failed to disable core dumps (RLIMIT_CORE=0)")
    }
    for key in ProcessInfo.processInfo.environment.keys {
        if key.hasPrefix("DYLD_") {
            throw SignerError.hardening("refused: DYLD_* environment variable present (\(key))")
        }
    }
    signal(SIGINT, wipeActiveSecretsAndExit)
    signal(SIGTERM, wipeActiveSecretsAndExit)
    signal(SIGHUP, wipeActiveSecretsAndExit)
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

// MARK: - Hex & Key Validation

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

private func validateSha256Hex(_ s: String, label: String) throws -> String {
    guard isLowerHex(s, length: 64) else {
        throw SignerError.policy("\(label) must be 64 lowercase hex chars")
    }
    return s
}

private func validateNonce(_ s: String) throws -> String {
    let bytes = Array(s.utf8)
    guard bytes.count >= 22 && bytes.count <= 128 else {
        throw SignerError.policy("nonce length must be 22..128 bytes")
    }
    for b in bytes {
        guard b >= 0x21 && b <= 0x7e else {
            throw SignerError.policy("nonce must contain printable ASCII [!-~] only")
        }
    }
    return s
}

private func sha256Hex(_ data: Data) -> String {
    let digest = SHA256.hash(data: data)
    return hexEncode(Data(digest))
}

// MARK: - Strict RFC 8785 JCS JSON Parser & Serializer

private enum JsonValue {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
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
                throw SignerError.json("duplicate object key '\(key)'")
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
                    throw SignerError.json("invalid escape '\\\(Character(UnicodeScalar(esc)))'")
                }
            } else {
                outBytes.append(b)
                idx += 1
            }
        }
        throw SignerError.json("unterminated string")
    }

    private mutating func parseNumber() throws -> JsonValue {
        let start = idx
        var isFloat = false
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
        if idx < bytes.count && bytes[idx] == 0x2e {
            isFloat = true
            idx += 1
            guard idx < bytes.count && bytes[idx] >= 0x30 && bytes[idx] <= 0x39 else {
                throw SignerError.json("invalid fraction in number")
            }
            while idx < bytes.count && bytes[idx] >= 0x30 && bytes[idx] <= 0x39 { idx += 1 }
        }
        if idx < bytes.count && (bytes[idx] == 0x65 || bytes[idx] == 0x45) {
            isFloat = true
            idx += 1
            if idx < bytes.count && (bytes[idx] == 0x2b || bytes[idx] == 0x2d) { idx += 1 }
            guard idx < bytes.count && bytes[idx] >= 0x30 && bytes[idx] <= 0x39 else {
                throw SignerError.json("invalid exponent in number")
            }
            while idx < bytes.count && bytes[idx] >= 0x30 && bytes[idx] <= 0x39 { idx += 1 }
        }
        let raw = String(bytes: bytes[start..<idx], encoding: .utf8)!
        if !isFloat {
            if raw == "-0" {
                throw SignerError.json("non-canonical -0 integer")
            }
            guard let iVal = Int64(raw) else {
                throw SignerError.json("integer out of Int64 range: \(raw)")
            }
            return .int(iVal)
        }
        guard let dVal = Double(raw), dVal.isFinite else {
            throw SignerError.json("non-finite JSON number: \(raw)")
        }
        return .double(dVal)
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
    case .double(let d):
        guard d.isFinite else {
            throw SignerError.json("non-finite float cannot be JCS-serialized")
        }
        if d == 0.0 { return "0" }
        if d.rounded(.towardZero) == d && abs(d) <= Double(kMaxSafeInt) {
            return String(Int64(d))
        }
        // Reject non-integer floats in canonical approval records/briefings if Swift formatting diverges
        return String(d)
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

// MARK: - Secure File I/O (no-follow, 0600 atomic publish)

private func readRegularFileNoFollow(_ path: String, label: String) throws -> Data {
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

    var existingStat = stat()
    if fstatat(dirFd, leaf, &existingStat, AT_SYMLINK_NOFOLLOW) == 0 {
        if !allowOverwrite {
            throw SignerError.io("\(label) already exists at '\(path)' (refusing overwrite)")
        }
        if (existingStat.st_mode & S_IFMT) != S_IFREG {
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
        written += n
    }
    if fchmod(tmpFd, 0o600) != 0 {
        throw SignerError.io("fchmod 0600 failed for \(label)")
    }
    _ = fcntl(tmpFd, F_FULLFSYNC)
    guard renameat(dirFd, tmpName, dirFd, leaf) == 0 else {
        throw SignerError.io("atomic rename failed for \(label): \(String(cString: strerror(errno)))")
    }
    cleanupTmp = false
    _ = fsync(dirFd)
}

// MARK: - SE Key Envelope (Ruling A Branch A1)

private struct KeyEnvelope {
    let host: String
    let keyId: String
    let sePubX963: Data
    let sePrivBlob: Data
    let ephPubX963: Data
    let salt: Data
    let sealedCombined: Data

    func aadAndInfo() -> Data {
        let s = "tendcf-owner-key-v\(kBlobFormatVersion)\u{0}\(kBlobPurpose)\u{0}\(host)\u{0}\(keyId)\u{0}\(hexEncode(sePubX963))\u{0}\(hexEncode(ephPubX963))"
        return Data(s.utf8)
    }

    func toCanonicalJson() throws -> Data {
        let obj: JsonValue = .object([
            "aes_gcm_combined_b64": .string(sealedCombined.base64EncodedString()),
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
            "format_version", "purpose", "host", "key_id",
            "se_public_key_x963_b64", "se_private_key_blob_b64",
            "ephemeral_public_key_x963_b64", "salt_b64", "aes_gcm_combined_b64",
        ]
        guard Set(obj.keys) == expectedKeys else {
            throw SignerError.policy("key blob contains unexpected or missing fields")
        }
        guard obj["format_version"]?.asInt == kBlobFormatVersion else {
            throw SignerError.policy("unsupported key blob format_version")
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

// MARK: - Foreground Owner-Attended TTY Enforcement (N3 / N6 / E10)

private func openOwnerForegroundTty() throws -> Int32 {
    let env = ProcessInfo.processInfo.environment
    if env["SSH_CONNECTION"] != nil || env["SSH_TTY"] != nil || env["SSH_CLIENT"] != nil {
        throw SignerError.tty("refused: SSH session detected; Touch ID consent requires physical console presence")
    }
    guard isatty(STDIN_FILENO) == 1 && isatty(STDERR_FILENO) == 1 else {
        throw SignerError.tty("refused: stdin and stderr must be attached to an interactive terminal")
    }
    let ttyFd = open("/dev/tty", O_RDWR | O_CLOEXEC)
    guard ttyFd >= 0 else {
        throw SignerError.tty("refused: no controlling /dev/tty available (non-interactive or detached session)")
    }
    let fgPgrp = tcgetpgrp(ttyFd)
    let myPgrp = getpgrp()
    guard fgPgrp > 0 && fgPgrp == myPgrp else {
        close(ttyFd)
        throw SignerError.tty("refused: process is not in the foreground terminal process group (owner-attended session required)")
    }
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

// MARK: - Complete Briefing & Proposal Validation (N2, N6, E4, E10)

private struct ValidatedTransaction {
    let proposalObj: [String: JsonValue]
    let proposalCanonicalBytes: Data
    let briefingSha256: String
    let host: String
    let hostId: String
    let signer: String
    let proposedSha256: String
    let baselineSha256: String?
    let nonce: String
    let approvalSeq: Int64
    let verdict: String
    let ceremonyClass: String
    let releaseVersionLabel: String
    let displayText: String
}

private func validateTransaction(
    proposalBytes: Data,
    briefingBytes: Data,
    expectedHost: String,
    expectedSigner: String
) throws -> ValidatedTransaction {
    let (propVal, propCanon) = try parseStrictCanonicalJcs(proposalBytes, label: "proposal")
    guard let prop = propVal.asObject else {
        throw SignerError.policy("proposal root must be a JSON object")
    }
    let (briefVal, briefCanon) = try parseStrictCanonicalJcs(briefingBytes, label: "briefing")
    guard let brief = briefVal.asObject else {
        throw SignerError.policy("briefing root must be a JSON object")
    }

    // E4: strict per-change only; refuse standing-enrollment and standing-application outright
    guard prop["schema_version"]?.asInt == 11 else {
        throw SignerError.policy("proposal schema_version must be 11")
    }
    let recordKind = prop["record_kind"]?.asString ?? ""
    guard recordKind == "per-change" else {
        throw SignerError.policy("E4 refused: only 'per-change' records are permitted (got '\(recordKind)')")
    }
    guard prop["signature"] == nil else {
        throw SignerError.policy("proposal must be unsigned (must not contain 'signature')")
    }
    let allowedPropKeys: Set<String> = [
        "schema_version", "record_kind", "host", "signer", "sig_alg",
        "baseline_sha256", "proposed_sha256", "nonce", "approval_seq",
        "briefing_sha256", "verdict", "refused", "ceremony_class",
    ]
    for k in prop.keys {
        guard allowedPropKeys.contains(k) else {
            throw SignerError.policy("proposal contains disallowed field '\(k)'")
        }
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

    let proposedSha = try validateSha256Hex(prop["proposed_sha256"]?.asString ?? "", label: "proposal.proposed_sha256")
    var baselineSha: String? = nil
    if let bVal = prop["baseline_sha256"] {
        guard let bStr = bVal.asString else {
            throw SignerError.policy("proposal.baseline_sha256 must be a string when present")
        }
        baselineSha = try validateSha256Hex(bStr, label: "proposal.baseline_sha256")
    }
    let nonce = try validateNonce(prop["nonce"]?.asString ?? "")
    guard let approvalSeq = prop["approval_seq"]?.asInt, approvalSeq >= 0 && approvalSeq <= kMaxSafeInt else {
        throw SignerError.policy("proposal.approval_seq must be an integer in 0..\(kMaxSafeInt)")
    }
    let verdict = prop["verdict"]?.asString ?? ""
    guard verdict == "accept" || verdict == "reject" || verdict == "withdraw" else {
        throw SignerError.policy("proposal.verdict must be accept, reject, or withdraw")
    }
    if verdict == "reject" {
        guard let refArr = prop["refused"]?.asArray, !refArr.isEmpty, refArr.allSatisfy({ $0.asString != nil }) else {
            throw SignerError.policy("verdict 'reject' requires non-empty string array 'refused'")
        }
    } else if prop["refused"] != nil {
        throw SignerError.policy("'refused' is only permitted when verdict is 'reject'")
    }
    let ceremonyClass = prop["ceremony_class"]?.asString ?? ""
    guard ceremonyClass == "ordinary" || ceremonyClass == "privileged" || ceremonyClass == "baseline" else {
        throw SignerError.policy("invalid proposal.ceremony_class")
    }

    // N2: compute briefing_sha256 over canonical briefing bytes and verify strict binding
    let computedBriefingSha = sha256Hex(briefCanon)
    if let propBriefSha = prop["briefing_sha256"]?.asString {
        _ = try validateSha256Hex(propBriefSha, label: "proposal.briefing_sha256")
        guard propBriefSha == computedBriefingSha else {
            throw SignerError.policy("N2 refused: proposal.briefing_sha256 does not match canonical briefing bytes")
        }
    } else if verdict == "accept" {
        throw SignerError.policy("N2 refused: proposal.briefing_sha256 is required on every pilot accept")
    }

    // Cross-check briefing fields against proposal & N6/E10 completeness verdict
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
        briefBaseline = try validateSha256Hex(s, label: "briefing.baseline_sha256")
    default:
        throw SignerError.policy("briefing.baseline_sha256 must be a sha256 string or null")
    }
    guard briefBaseline == baselineSha else {
        throw SignerError.policy("briefing.baseline_sha256 does not match proposal.baseline_sha256")
    }
    guard let v11Brief = brief["v11_briefing"]?.asObject,
          let comp = v11Brief["display_completeness"]?.asObject,
          comp["complete"]?.asBool == true else {
        throw SignerError.policy("N6/E10 refused: briefing v11_briefing.display_completeness.complete is not true")
    }

    let hostId = brief["host_id"]?.asString ?? "<unknown-host>"
    let relVer = brief["new_release_version"]?.asInt.map { "v\($0)" } ?? "v?"

    // Render complete, non-truncated owner display text for /dev/tty
    var lines: [String] = []
    lines.append("========================================================================")
    lines.append("  TENDCF OWNER APPROVAL CEREMONY (Schema v11 · Touch ID / Secure Enclave)")
    lines.append("========================================================================")
    lines.append("Host ID:          \(hostId)")
    lines.append("Host Key:         \(propHost)")
    lines.append("Signer Key:       \(propSigner)")
    lines.append("Release Version:  \(relVer)")
    lines.append("Verdict:          \(verdict)")
    lines.append("Ceremony Class:   \(ceremonyClass)")
    lines.append("Approval Seq:     \(approvalSeq)")
    lines.append("Device Nonce:     \(nonce)")
    lines.append("Baseline SHA256:  \(baselineSha ?? "<none: first adoption>")")
    lines.append("Proposed SHA256:  \(proposedSha)")
    lines.append("Briefing SHA256:  \(computedBriefingSha)")
    lines.append("Display Complete: true (verified by helper)")
    lines.append("------------------------------------------------------------------------")
    lines.append("BRIEFING SUMMARY:")
    if let summaryArr = brief["summary"]?.asArray {
        for item in summaryArr {
            if let s = item.asString {
                lines.append("  \(s)")
            }
        }
    }
    lines.append("------------------------------------------------------------------------")
    lines.append("FULL CANONICAL BRIEFING (NON-TRUNCATED, \(briefCanon.count) bytes):")
    lines.append(String(decoding: briefCanon, as: UTF8.self))
    lines.append("========================================================================")

    return ValidatedTransaction(
        proposalObj: prop,
        proposalCanonicalBytes: propCanon,
        briefingSha256: computedBriefingSha,
        host: propHost,
        hostId: hostId,
        signer: propSigner,
        proposedSha256: proposedSha,
        baselineSha256: baselineSha,
        nonce: nonce,
        approvalSeq: approvalSeq,
        verdict: verdict,
        ceremonyClass: ceremonyClass,
        releaseVersionLabel: relVer,
        displayText: lines.joined(separator: "\n") + "\n"
    )
}

// MARK: - Subcommands

private func cmdInit(blobPath: String, hostKeyRaw: String) throws {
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

    // Generate 32-byte Ed25519 seed inside helper; wipe on exit
    var seedBytes = [UInt8](repeating: 0, count: 32)
    guard SecRandomCopyBytes(kSecRandomDefault, seedBytes.count, &seedBytes) == errSecSuccess else {
        throw SignerError.crypto("SecRandomCopyBytes failed for Ed25519 seed")
    }
    let keyId: String = try seedBytes.withUnsafeMutableBytes { raw -> String in
        gActiveSecretPtr = raw.baseAddress
        gActiveSecretLen = raw.count
        defer {
            wipeBytes(raw.baseAddress, raw.count)
            gActiveSecretPtr = nil
            gActiveSecretLen = 0
        }
        let edPriv = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(raw))
        let derivedKeyId = "ed25519:\(hexEncode(edPriv.publicKey.rawRepresentation))"

        var saltBytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, saltBytes.count, &saltBytes) == errSecSuccess else {
            throw SignerError.crypto("SecRandomCopyBytes failed for HKDF salt")
        }
        let salt = Data(saltBytes)
        let sePubData = sePriv.publicKey.x963Representation
        let ephPubData = ephPriv.publicKey.x963Representation
        let envStub = KeyEnvelope(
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
        let sealed = try AES.GCM.seal(Data(raw), using: symKey, authenticating: info)
        guard let combined = sealed.combined else {
            throw SignerError.crypto("AES-GCM combined representation unavailable")
        }
        let finalEnv = KeyEnvelope(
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
        return derivedKeyId
    }

    let report: JsonValue = .object([
        "blob_path": .string(blobPath),
        "host": .string(hostKey),
        "key_id": .string(keyId),
        "status": .string("initialized"),
    ])
    print(try jcsSerialize(report))
}

private func cmdVerifyBlob(blobPath: String, hostKeyRaw: String) throws {
    let hostKey = try validateEd25519KeyId(hostKeyRaw, label: "--host")
    let raw = try readRegularFileNoFollow(blobPath, label: "key blob")
    let env = try KeyEnvelope.parse(raw, expectedHost: hostKey)
    _ = try P256.KeyAgreement.PublicKey(x963Representation: env.sePubX963)
    _ = try P256.KeyAgreement.PublicKey(x963Representation: env.ephPubX963)
    let report: JsonValue = .object([
        "host": .string(env.host),
        "key_id": .string(env.keyId),
        "se_blob_bytes": .int(Int64(env.sePrivBlob.count)),
        "status": .string("valid"),
    ])
    print(try jcsSerialize(report))
}

private func cmdSign(
    blobPath: String,
    hostKeyRaw: String,
    signerKeyRaw: String,
    proposalPath: String,
    briefingPath: String,
    outPath: String
) throws {
    let hostKey = try validateEd25519KeyId(hostKeyRaw, label: "--host")
    let signerKey = try validateEd25519KeyId(signerKeyRaw, label: "--signer")

    // 1. Validate inputs fail-closed BEFORE opening TTY or touching Secure Enclave
    let blobBytes = try readRegularFileNoFollow(blobPath, label: "key blob")
    let env = try KeyEnvelope.parse(blobBytes, expectedHost: hostKey)
    guard env.keyId == signerKey else {
        throw SignerError.policy("key blob key_id does not match --signer")
    }
    let proposalBytes = try readRegularFileNoFollow(proposalPath, label: "proposal")
    let briefingBytes = try readRegularFileNoFollow(briefingPath, label: "briefing")
    let tx = try validateTransaction(
        proposalBytes: proposalBytes,
        briefingBytes: briefingBytes,
        expectedHost: hostKey,
        expectedSigner: signerKey
    )

    // 2. Enforce owner-attended foreground console TTY (refuse piped/background/SSH)
    let ttyFd = try openOwnerForegroundTty()
    defer { close(ttyFd) }

    guard SecureEnclave.isAvailable else {
        throw SignerError.crypto("Secure Enclave is not available on this host")
    }

    // 3. Render complete, non-truncated briefing directly to /dev/tty and require explicit confirmation
    try writeAll(ttyFd, tx.displayText)
    let expectedPhrase = tx.verdict
    try writeAll(ttyFd, "Type '\(expectedPhrase)' and press Enter to proceed to Touch ID (anything else aborts): ")
    let answer = try readLineFromFd(ttyFd).trimmingCharacters(in: .whitespacesAndNewlines)
    guard answer == expectedPhrase else {
        throw SignerError.policy("aborted by owner at TTY confirmation prompt")
    }

    // 4. Fresh biometric-only LAContext (zero reuse, zero password/Watch fallback)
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
    ctx.localizedReason = "tendcf \(tx.verdict) \(tx.hostId) \(tx.releaseVersionLabel) prop=\(tx.proposedSha256.prefix(12)) nonce=\(tx.nonce.prefix(12)) brief=\(tx.briefingSha256.prefix(12))"

    // 5. Unwrap Ed25519 seed via SE .biometryCurrentSet key agreement and sign exact canonical proposal bytes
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
    guard seedData.count == 32 else {
        throw SignerError.crypto("unwrapped Ed25519 seed has invalid length")
    }

    let sigHex: String = try seedData.withUnsafeMutableBytes { raw -> String in
        gActiveSecretPtr = raw.baseAddress
        gActiveSecretLen = raw.count
        defer {
            wipeBytes(raw.baseAddress, raw.count)
            gActiveSecretPtr = nil
            gActiveSecretLen = 0
        }
        let edPriv = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(raw))
        let actualKeyId = "ed25519:\(hexEncode(edPriv.publicKey.rawRepresentation))"
        guard actualKeyId == env.keyId && actualKeyId == signerKey else {
            throw SignerError.crypto("unwrapped Ed25519 public key mismatch against enrolled pin")
        }
        let signature = try edPriv.signature(for: tx.proposalCanonicalBytes)
        guard edPriv.publicKey.isValidSignature(signature, for: tx.proposalCanonicalBytes) else {
            throw SignerError.crypto("self-verification of Ed25519 signature failed")
        }
        return "ed25519-sig:\(hexEncode(signature))"
    }

    var signedObj = tx.proposalObj
    signedObj["signature"] = .string(sigHex)
    let signedJson = Data((try jcsSerialize(.object(signedObj))).utf8)
    try writeFileAtomic0600(outPath, data: signedJson, allowOverwrite: false, label: "signed approval record")

    let report: JsonValue = .object([
        "briefing_sha256": .string(tx.briefingSha256),
        "out_path": .string(outPath),
        "proposed_sha256": .string(tx.proposedSha256),
        "signer": .string(signerKey),
        "status": .string("signed"),
        "verdict": .string(tx.verdict),
    ])
    print(try jcsSerialize(report))
}

// MARK: - CLI Argument Parsing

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
        throw SignerError.usage("subcommand required: init | verify-blob | sign")
    }
    let rest = Array(args.dropFirst())
    switch sub {
    case "init":
        let flags = try parseFlagMap(rest)
        guard Set(flags.keys) == ["--blob", "--host"] else {
            throw SignerError.usage("init accepts strictly --blob PATH --host ed25519:<hex>")
        }
        try cmdInit(
            blobPath: try requireFlag(flags, "--blob"),
            hostKeyRaw: try requireFlag(flags, "--host")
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
    case "sign":
        let flags = try parseFlagMap(rest)
        guard Set(flags.keys) == ["--blob", "--host", "--signer", "--proposal", "--briefing", "--out"] else {
            throw SignerError.usage("sign accepts strictly --blob --host --signer --proposal --briefing --out")
        }
        try cmdSign(
            blobPath: try requireFlag(flags, "--blob"),
            hostKeyRaw: try requireFlag(flags, "--host"),
            signerKeyRaw: try requireFlag(flags, "--signer"),
            proposalPath: try requireFlag(flags, "--proposal"),
            briefingPath: try requireFlag(flags, "--briefing"),
            outPath: try requireFlag(flags, "--out")
        )
    default:
        throw SignerError.usage("unknown subcommand '\(sub)' (expected: init | verify-blob | sign)")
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
