import Foundation

/// 主 App 与小组件扩展之间的共享文件位置
///
/// 扩展被沙盒隔离，读不到 `~/Library/Application Support`，
/// 所以主 App 每次保存时把同一份 JSON 镜像到：
///   1. App Group 容器（沙盒扩展的正式通道）
///   2. 扩展自身的沙盒容器
/// 扩展侧按同样顺序回读，任一命中即可。
enum SharedStorage {
    static let groupID = "group.local.twofa.widget"
    static let extensionBundleID = "local.twofa.widget.extension"
    static let fileName = "accounts.json"

    private static var realHome: URL {
        // 沙盒里 homeDirectoryForCurrentUser 指向容器，这里取真实家目录
        if let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir {
            return URL(fileURLWithPath: String(cString: dir), isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser
    }

    /// 原始位置：~/Library/Application Support/TwoFAWidget/accounts.json
    static var appSupportURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/TwoFAWidget/\(fileName)")
    }

    /// App Group 容器
    static var groupContainerURL: URL {
        realHome.appendingPathComponent("Library/Group Containers/\(groupID)/\(fileName)")
    }

    /// 扩展的沙盒容器（主 App 未沙盒，可直接写进去）
    static var extensionContainerURL: URL {
        realHome.appendingPathComponent(
            "Library/Containers/\(extensionBundleID)/Data/Library/Application Support/TwoFAWidget/\(fileName)"
        )
    }

    /// 主 App 侧需要写入的所有位置
    static var writeURLs: [URL] {
        [appSupportURL, groupContainerURL, extensionContainerURL]
    }

    /// 扩展侧读取位置
    ///
    /// 注意：不要在沙盒扩展里调用 containerURL(forSecurityApplicationGroupIdentifier:)——
    /// 没有 App Group 权限时会阻塞等待容器解析，导致 WidgetKit 看门狗超时。
    /// 沙盒内 homeDirectoryForCurrentUser 本身就是扩展容器，直接读即可。
    static func readURLs() -> [URL] {
        [appSupportURL]
    }
}
