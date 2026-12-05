import Foundation

/// 首次启动时写入的默认名单（之后以 Application Support 里的 accounts.json 为准）
enum Secrets {
    static let accounts: [Account] = [
        Account(name: "张三", secret: "AAAAAAAAAAAAAAAA"),
        Account(name: "李四", secret: "BBBBBBBBBBBBBBBB"),
    ]
}
