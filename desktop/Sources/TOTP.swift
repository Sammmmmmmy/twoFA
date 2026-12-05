import Foundation
import CryptoKit

enum TOTP {
    /// Base32 (RFC 4648) 解码，忽略空格、连字符和填充符
    static func base32Decode(_ input: String) -> [UInt8] {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var lookup: [Character: Int] = [:]
        for (i, c) in alphabet.enumerated() { lookup[c] = i }

        var buffer = 0
        var bitsLeft = 0
        var out: [UInt8] = []
        for ch in input.uppercased() {
            if ch == " " || ch == "-" || ch == "=" { continue }
            guard let v = lookup[ch] else { continue }
            buffer = (buffer << 5) | v
            bitsLeft += 5
            if bitsLeft >= 8 {
                bitsLeft -= 8
                out.append(UInt8((buffer >> bitsLeft) & 0xFF))
            }
        }
        return out
    }

    /// 生成 6 位 TOTP（HMAC-SHA1，默认 30 秒步长）
    static func code(secret: String, period: Int = 30, digits: Int = 6, at date: Date = Date()) -> String {
        let keyBytes = base32Decode(secret)
        guard !keyBytes.isEmpty else { return String(repeating: "-", count: digits) }

        let key = SymmetricKey(data: Data(keyBytes))
        let counter = UInt64(max(0, date.timeIntervalSince1970 / Double(period)))
        var bigEndian = counter.bigEndian
        let message = Data(bytes: &bigEndian, count: 8)

        let mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        guard mac.count == 20 else { return String(repeating: "-", count: digits) }

        let offset = Int(mac[19] & 0x0F)
        let truncated = (UInt32(mac[offset] & 0x7F) << 24)
            | (UInt32(mac[offset + 1]) << 16)
            | (UInt32(mac[offset + 2]) << 8)
            | UInt32(mac[offset + 3])

        var modulus: UInt32 = 1
        for _ in 0..<digits { modulus *= 10 }
        let value = truncated % modulus
        return String(format: "%0\(digits)ld", Int(value))
    }

    /// 当前步长剩余秒数
    static func secondsRemaining(period: Int = 30, at date: Date = Date()) -> Double {
        let r = Double(period) - date.timeIntervalSince1970.truncatingRemainder(dividingBy: Double(period))
        return r > 0 ? r : Double(period)
    }
}
