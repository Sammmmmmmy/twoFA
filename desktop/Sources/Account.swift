import Foundation

struct Account: Identifiable, Codable, Hashable {
    var id: UUID
    var name: String
    var secret: String

    init(id: UUID = UUID(), name: String, secret: String) {
        self.id = id
        self.name = name
        self.secret = secret
    }

    /// 去掉空格 / 连字符后的密钥
    var normalizedSecret: String {
        secret.uppercased().filter { !$0.isWhitespace && $0 != "-" }
    }

    var hasValidSecret: Bool {
        !TOTP.base32Decode(normalizedSecret).isEmpty
    }
}
