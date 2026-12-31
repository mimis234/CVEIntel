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
    var notifications: [BackupNotification]
    var revisions: [BackupRevision]
    var searches: [BackupSearch]

    init(schemaVersion: Int = 2, exportedAt: Date = Date(), favorites: [BackupFavorite],
         follows: [BackupFollow], settings: BackupSettings, activity: [BackupActivity],
         notifications: [BackupNotification] = [], revisions: [BackupRevision] = [],
         searches: [BackupSearch] = []) {
        self.schemaVersion = schemaVersion
        self.exportedAt = exportedAt
        self.favorites = favorites
        self.follows = follows
        self.settings = settings
        self.activity = activity
        self.notifications = notifications
        self.revisions = revisions
        self.searches = searches
    }

    enum CodingKeys: String, CodingKey {
        case schemaVersion, exportedAt, favorites, follows, settings, activity
        case notifications, revisions, searches
    }

    /// Schema v1 files only carried favorites, follows, settings and activity.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try container.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? 1
        exportedAt = try container.decodeIfPresent(Date.self, forKey: .exportedAt) ?? Date()
        favorites = try container.decodeIfPresent([BackupFavorite].self, forKey: .favorites) ?? []
        follows = try container.decodeIfPresent([BackupFollow].self, forKey: .follows) ?? []
        settings = try container.decodeIfPresent(BackupSettings.self, forKey: .settings)
            ?? BackupSettings(minimumScore: 7, kevOnly: false, quietEnabled: false, quietStart: 1320,
                              quietEnd: 480, quietTimeZone: "Asia/Shanghai", autoTranslate: true)
        activity = try container.decodeIfPresent([BackupActivity].self, forKey: .activity) ?? []
        notifications = try container.decodeIfPresent([BackupNotification].self, forKey: .notifications) ?? []
        revisions = try container.decodeIfPresent([BackupRevision].self, forKey: .revisions) ?? []
        searches = try container.decodeIfPresent([BackupSearch].self, forKey: .searches) ?? []
    }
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

struct BackupNotification: Codable {
    var cveId: String
    var cna: String
    var summary: String
    var severity: String
    var receivedAt: Date
    var isRead: Bool
}

struct BackupRevision: Codable {
    var key: String
    var cveId: String
    var capturedAt: Date
    var revision: Date?
    var digest: String
    var changed: String
    var snapshot: Data
}

struct BackupSearch: Codable {
    var term: String
    var at: Date
    var count: Int
}

enum BackupError: LocalizedError {
    case tooLarge
    case unsupported

    var errorDescription: String? {
        switch self {
        case .tooLarge: return "备份文件超过 100 MB，已拒绝导入。"
        case .unsupported: return "不支持的备份版本，请升级应用后再试。"
        }
    }
}
