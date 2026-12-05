import Foundation
import Combine

/// 账号列表的单一数据源：内存 + 本地 JSON 持久化
final class AccountStore: ObservableObject {
    @Published var accounts: [Account] {
        didSet { persist() }
    }

    private let fileURL: URL

    var storagePath: String { fileURL.path }

    init(storageName: String = "accounts.json", seed: [Account] = Secrets.accounts) {
        let dir = FileManager.default
            .urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("TwoFAWidget", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        fileURL = dir.appendingPathComponent(storageName)

        if let data = try? Data(contentsOf: fileURL),
           let saved = try? JSONDecoder().decode([Account].self, from: data) {
            accounts = saved
        } else {
            accounts = seed
            persist()   // 首次启动把默认名单落盘，方便用户在设置里继续编辑
        }
    }

    // MARK: - 编辑

    func addAccount() {
        accounts.append(Account(name: "新账号", secret: ""))
    }

    func remove(_ id: UUID) {
        accounts.removeAll { $0.id == id }
    }

    func move(from source: IndexSet, to destination: Int) {
        let moving = source.map { accounts[$0] }
        for index in source.sorted(by: >) { accounts.remove(at: index) }
        let target = destination - source.filter { $0 < destination }.count
        accounts.insert(contentsOf: moving, at: max(0, min(target, accounts.count)))
    }

    // MARK: - 持久化

    private func persist() {
        guard let data = try? JSONEncoder().encode(accounts) else { return }
        try? data.write(to: fileURL, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                               ofItemAtPath: fileURL.path)

        // 同步给小组件：App Group 容器 + 扩展沙盒容器
        for url in SharedStorage.writeURLs where url != fileURL {
            let dir = url.deletingLastPathComponent()
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            try? data.write(to: url, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                                   ofItemAtPath: url.path)
        }
    }
}
