import Foundation

// 命令行校对工具：打印当前时间下每个人的验证码与剩余秒数
let now = Date()
let fmt = DateFormatter()
fmt.dateFormat = "HH:mm:ss"
print("时间: \(fmt.string(from: now))")

let store = AccountStore(storageName: "accounts.json", seed: Secrets.accounts)
print("数据源: \(store.storagePath)")
for account in store.accounts {
    let code = TOTP.code(secret: account.normalizedSecret, at: now)
    let left = Int(TOTP.secondsRemaining(period: 30, at: now).rounded(.up))
    print("\(account.name)\t\(code)\t剩余 \(left)s")
}
