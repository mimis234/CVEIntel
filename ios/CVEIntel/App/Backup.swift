import Foundation

/// Versioned, human readable backup of everything the app keeps on device.
/// Secrets (sync key, device token, worker address) are never included.
struct BackupBundle: Codable {
    var schemaVersion: Int
    var exportedAt: Date
    var favorites: [BackupFavorite]
    var follows: [BackupFollow]
    var settings: BackupSettings
    var activity: [BackupActivity]
}

struct BackupFavorite: Codable {
    var cveId: String
    var snapshot: Data
    var favoriteAt: Date
    var tags: String
    var note: String
}

struct BackupFollow: Codable {
    var shortName: String
    var name: String
    var minimumScore: Int
    var kevOnly: Bool
    var muted: Bool
}

struct BackupSettings: Codable {
    var minimumScore: Int
    var kevOnly: Bool
    var quietEnabled: Bool
    var quietStart: Int
    var quietEnd: Int
    var quietTimeZone: String
    var autoTranslate: Bool
}

struct BackupActivity: Codable {
    var at: Date
    var kind: String
    var cveId: String
    var cna: String
    var title: String
    var detail: String
}

enum BackupError: LocalizedError {
    case tooLarge
    case unsupported

    var errorDescription: String? {
        switch self {
        case .tooLarge: return "备份文件超过 10 MB，已拒绝导入。"
        case .unsupported: return "不支持的备份版本，请升级应用后再试。"
        }
    }
}
