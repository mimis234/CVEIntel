import Foundation
import SwiftData

// A single JSON snapshot can be retained by both a favorite and an opened alert.
@Model final class StoredCVE {
    @Attribute(.unique) var cveId: String
    var snapshot: Data
    var savedAt: Date
    var favoriteAt: Date?
    var fromNotification: Bool
    var withdrawn: Bool = false
    var tags: String
    var note: String

    init(id: String, snapshot: Data) {
        cveId = id
        self.snapshot = snapshot
        savedAt = Date()
        fromNotification = false
        tags = ""
        note = ""
    }

    var value: CVE? { try? JSONDecoder().decode(CVE.self, from: snapshot) }
}

@Model final class FollowedCNA {
    @Attribute(.unique) var key: String
    var shortName: String
    var name: String
    var followedAt: Date
    var minimumScore: Int = 0
    var kevOnly: Bool = false
    var muted: Bool = false

    init(_ shortName: String, name: String) {
        self.shortName = shortName
        // The official directory contains distinct "Snow" and "SNOW" publishers.
        key = shortName
        self.name = name
        followedAt = Date()
    }
}

@Model final class ReadCVE {
    @Attribute(.unique) var cveId: String
    var date: Date

    init(_ id: String) {
        cveId = id
        date = Date()
    }
}

@Model final class NotificationRecord {
    @Attribute(.unique) var cveId: String
    var cna: String
    var summary: String
    var severity: String
    var receivedAt: Date
    var isRead: Bool

    init(_ notice: PushNotice) {
        cveId = notice.id
        cna = notice.cna
        summary = notice.summary
        severity = notice.severity
        receivedAt = notice.date
        isRead = false
    }

    init(cveId: String, cna: String, summary: String, severity: String, receivedAt: Date, isRead: Bool) {
        self.cveId = cveId
        self.cna = cna
        self.summary = summary
        self.severity = severity.uppercased()
        self.receivedAt = receivedAt
        self.isRead = isRead
    }
}

/// Recent search terms, kept without a size limit so the full search history
/// can be reviewed and exported.
@Model final class SearchRecord {
    @Attribute(.unique) var key: String
    var term: String
    var at: Date
    var count: Int

    init(term: String, at: Date = Date(), count: Int = 1) {
        self.term = term
        key = term.lowercased()
        self.at = at
        self.count = count
    }
}

@Model final class CachedTranslation {
    @Attribute(.unique) var key: String
    var cveId: String
    var text: String
    var savedAt: Date

    init(key: String, cveId: String, text: String) {
        self.key = key
        self.cveId = cveId
        self.text = text
        savedAt = Date()
    }

    /// Keyed by CVE ID and a stable fingerprint of the source text, so an
    /// updated publisher description is translated again instead of reusing
    /// a stale translation.
    static func key(id: String, source: String) -> String {
        TranslationCacheKey.make(id: id, source: source)
    }
}

@Model final class AppSettings {
    @Attribute(.unique) var key: String
    var notificationsEnabled: Bool
    var workerOrigin: String
    var needsSync: Bool
    var lastSync: Date?
    var minimumScore: Int = 0
    var kevOnly: Bool = false
    var quietEnabled: Bool = false
    var quietStart: Int = 1320
    var quietEnd: Int = 480
    var quietTimeZone: String = "Asia/Shanghai"
    var preferCVEServices: Bool = false
    var autoTranslate: Bool = true

    init() {
        key = "local"
        notificationsEnabled = false
        workerOrigin = ""
        needsSync = false
        // Focus on high and critical by default; existing installs keep their choice.
        minimumScore = 7
    }
}

/// Kinds of local audit events. High frequency browsing is tracked separately by
/// `ReadCVE`, so this log only records deliberate actions and state changes.
enum ActivityKind: String, CaseIterable {
    case favorite, unfavorite, annotate, follow, unfollow, rule, notice, escalated
    case export, importData, prune, other

    var title: String {
        switch self {
        case .favorite: return "收藏"
        case .unfavorite: return "取消收藏"
        case .annotate: return "标签备注"
        case .follow: return "关注 CNA"
        case .unfollow: return "取消关注"
        case .rule: return "通知规则"
        case .notice: return "收到通知"
        case .escalated: return "风险升级"
        case .export: return "导出备份"
        case .importData: return "导入备份"
        case .prune: return "清理记录"
        case .other: return "其他"
        }
    }

    var group: ActivityGroup {
        switch self {
        case .escalated: return .risk
        case .favorite, .unfavorite, .annotate: return .collection
        case .follow, .unfollow, .rule: return .rule
        case .notice: return .notice
        case .export, .importData, .prune: return .data
        case .other: return .other
        }
    }
}

enum ActivityGroup: String, CaseIterable, Identifiable {
    case all = "全部"
    case risk = "风险升级"
    case collection = "收藏"
    case rule = "规则"
    case notice = "通知"
    case data = "数据"
    case other = "其他"

    var id: String { rawValue }
}

@Model final class ActivityRecord {
    @Attribute(.unique) var recordId: String
    var at: Date
    var kind: String
    var cveId: String
    var cna: String
    var title: String
    var detail: String

    init(kind: ActivityKind, cveId: String = "", cna: String = "", title: String, detail: String = "") {
        recordId = UUID().uuidString
        at = Date()
        self.kind = kind.rawValue
        self.cveId = cveId
        self.cna = cna
        self.title = title
        self.detail = detail
    }

    var value: ActivityKind { ActivityKind(rawValue: kind) ?? .other }
}

/// Archived revision of a cached CVE snapshot, kept so the app can show what
/// changed and detect risk escalations.
@Model final class SnapshotRevision {
    @Attribute(.unique) var key: String
    var cveId: String
    var capturedAt: Date
    var revision: Date?
    var digest: String
    var changed: String
    var snapshot: Data

    init(key: String, cveId: String, revision: Date?, digest: String, changed: String, snapshot: Data,
         capturedAt: Date = Date()) {
        self.key = key
        self.cveId = cveId
        self.capturedAt = capturedAt
        self.revision = revision
        self.digest = digest
        self.changed = changed
        self.snapshot = snapshot
    }
}
