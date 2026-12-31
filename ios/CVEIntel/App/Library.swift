import Foundation
import Observation
import SwiftData

@MainActor @Observable final class Library {
    let provider: any IntelProviding
    let latest = FeedSession()
    let settings: AppSettings
    // Releasing the container resets its main context and invalidates the live models.
    private let container: ModelContainer
    @ObservationIgnored private let context: ModelContext
    @ObservationIgnored var subscriptionChanged: (() -> Void)?
    private(set) var stored: [String: StoredCVE] = [:]
    private(set) var follows: [String: FollowedCNA] = [:]
    private(set) var read: Set<String> = []
    private(set) var history: [String: NotificationRecord] = [:]
    private(set) var translations: [String: String] = [:]
    @ObservationIgnored private var translationRecords: [String: CachedTranslation] = [:]
    private(set) var activity: [ActivityRecord] = []
    private(set) var revisions: [String: [SnapshotRevision]] = [:]
    @ObservationIgnored private var revisionKeys: Set<String> = []
    private(set) var searches: [SearchRecord] = []
    var failure: String?
    var pushed: PushNotice?

    static func makeContainer(inMemory: Bool = false) throws -> ModelContainer {
        let schema = Schema([StoredCVE.self, ReadCVE.self, FollowedCNA.self, NotificationRecord.self,
                             CachedTranslation.self, AppSettings.self,
                             ActivityRecord.self, SnapshotRevision.self, SearchRecord.self])
        return try ModelContainer(for: schema, configurations: [
            ModelConfiguration(schema: schema, isStoredInMemoryOnly: inMemory, cloudKitDatabase: .none)
        ])
    }

    init(container: ModelContainer, provider: any IntelProviding = IntelProvider()) throws {
        self.container = container
        self.provider = provider
        let context = container.mainContext
        context.autosaveEnabled = false
        self.context = context
        if let saved = try context.fetch(FetchDescriptor<AppSettings>()).first {
            settings = saved
        } else {
            let config = AppSettings()
            context.insert(config)
            try context.save()
            settings = config
        }

        for item in try context.fetch(FetchDescriptor<StoredCVE>()) { stored[item.cveId] = item }
        for cna in try context.fetch(FetchDescriptor<FollowedCNA>()) { follows[cna.key] = cna }
        for item in try context.fetch(FetchDescriptor<NotificationRecord>()) { history[item.cveId] = item }
        for item in try context.fetch(FetchDescriptor<CachedTranslation>()) {
            translationRecords[item.key] = item
            translations[item.key] = item.text
        }
        read = Set(try context.fetch(FetchDescriptor<ReadCVE>()).map(\.cveId))
        activity = try context.fetch(FetchDescriptor<ActivityRecord>()).sorted { $0.at > $1.at }
        for revision in try context.fetch(FetchDescriptor<SnapshotRevision>()) {
            revisions[revision.cveId, default: []].append(revision)
            revisionKeys.insert(revision.key)
        }
        for key in revisions.keys {
            revisions[key]?.sort { $0.capturedAt > $1.capturedAt }
        }
        searches = try context.fetch(FetchDescriptor<SearchRecord>()).sorted { $0.at > $1.at }
    }

    // MARK: - Audit log

    func log(_ kind: ActivityKind, cveId: String = "", cna: String = "", title: String, detail: String = "") {
        let record = ActivityRecord(kind: kind, cveId: cveId, cna: cna, title: title, detail: detail)
        context.insert(record)
        activity.insert(record, at: 0)
        _ = save()
    }

    func clearActivity() {
        for item in activity { context.delete(item) }
        activity.removeAll()
        if save() { log(.prune, title: "清除全部活动记录") }
    }

    func snapshotRevisions(for id: String) -> [SnapshotRevision] { revisions[id] ?? [] }

    // MARK: - Search history

    func recordSearch(_ input: String) {
        let term = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty else { return }
        let key = term.lowercased()
        if let existing = searches.first(where: { $0.key == key }) {
            existing.term = term
            existing.at = Date()
            existing.count += 1
            _ = save()
        } else {
            let record = SearchRecord(term: term)
            context.insert(record)
            searches.append(record)
            _ = save()
        }
        searches.sort { $0.at > $1.at }
    }

    func removeSearch(_ record: SearchRecord) {
        context.delete(record)
        searches.removeAll { $0.key == record.key }
        _ = save()
    }

    func clearSearches() {
        guard !searches.isEmpty else { return }
        for record in searches { context.delete(record) }
        searches.removeAll()
        _ = save()
    }

    @discardableResult
    func save() -> Bool {
        do {
            try context.save()
            return true
        } catch {
            context.rollback()
            failure = "保存失败，变更已撤销。\(error.localizedDescription)"
            return false
        }
    }

    func isFavorite(_ id: String) -> Bool { stored[id]?.favoriteAt != nil }

    func toggleFavorite(_ item: CVE) {
        if let existing = stored[item.id], existing.favoriteAt != nil {
            if existing.fromNotification {
                existing.favoriteAt = nil
                existing.note = ""
                existing.tags = ""
                save()
            } else {
                context.delete(existing)
                if save() { stored.removeValue(forKey: item.id) }
            }
            log(.unfavorite, cveId: item.id, cna: item.cna, title: "取消收藏 \(item.id)")
        } else if let existing = stored[item.id] {
            existing.favoriteAt = Date()
            if save() { log(.favorite, cveId: item.id, cna: item.cna, title: "收藏 \(item.id)", detail: RiskLine.text(for: item)) }
        } else {
            cache(item, favorite: true)
            log(.favorite, cveId: item.id, cna: item.cna, title: "收藏 \(item.id)", detail: RiskLine.text(for: item))
        }
    }

    func annotate(id: String, tags: String, note: String) {
        guard let record = stored[id], record.favoriteAt != nil else { return }
        let newTags = tags.trimmingCharacters(in: .whitespacesAndNewlines)
        let newNote = note.trimmingCharacters(in: .whitespacesAndNewlines)
        let changed = record.tags != newTags || record.note != newNote
        record.tags = newTags
        record.note = newNote
        if save(), changed { log(.annotate, cveId: id, title: "更新 \(id) 的标签备注") }
    }

    func cache(_ item: CVE, favorite: Bool = false, fromNotification: Bool = false) {
        guard favorite || fromNotification || stored[item.id] != nil else { return }
        do {
            let data = try JSONEncoder().encode(item)
            let existing = stored[item.id]
            let record = existing ?? StoredCVE(id: item.id, snapshot: data)
            if existing == nil {
                context.insert(record)
            } else if record.snapshot != data {
                archive(previous: record, current: item)
            }
            record.snapshot = data
            record.savedAt = Date()
            record.withdrawn = false
            if favorite { record.favoriteAt = Date() }
            if fromNotification { record.fromNotification = true }
            if save() { stored[item.id] = record }
        } catch {
            failure = "无法缓存 \(item.id)。\(error.localizedDescription)"
        }
    }

    // MARK: - Snapshot history

    private func archive(previous: StoredCVE, current: CVE) {
        let oldData = previous.snapshot
        guard let old = try? JSONDecoder().decode(CVE.self, from: oldData) else { return }
        let changed = SnapshotDiff.summary(old: old, new: current)
        let digest = Self.digest(oldData)
        let key = "\(previous.cveId)#\(digest)"
        if !revisionKeys.contains(key) {
            let revision = SnapshotRevision(key: key, cveId: previous.cveId, revision: old.updated,
                                            digest: digest, changed: changed, snapshot: oldData)
            context.insert(revision)
            revisionKeys.insert(key)
            revisions[previous.cveId, default: []].insert(revision, at: 0)
        }
        if Risk.escalated(old: old, new: current) {
            log(.escalated, cveId: previous.cveId, cna: current.cna.isEmpty ? old.cna : current.cna,
                title: "风险升级 \(previous.cveId) · \(current.riskTier.badge) \(current.riskTier.title)",
                detail: changed)
        }
    }

    private static func digest(_ data: Data) -> String {
        var hash: UInt64 = 0xcbf29ce484222325
        for byte in data {
            hash ^= UInt64(byte)
            hash = hash &* 0x100000001b3
        }
        return String(hash, radix: 16)
    }

    func retainNotificationDetail(_ id: String) {
        guard let entry = stored[id], !entry.fromNotification else { return }
        entry.fromNotification = true
        save()
    }

    func markWithdrawn(_ id: String) {
        guard let entry = stored[id] else { return }
        entry.withdrawn = true
        save()
    }

    func clearNotificationCache() {
        var removed: [String] = []
        for (id, entry) in stored where entry.fromNotification {
            if entry.favoriteAt == nil {
                removed.append(id)
                context.delete(entry)
            } else {
                entry.fromNotification = false
            }
        }
        if save() { for id in removed { stored.removeValue(forKey: id) } }
    }

    func markRead(_ id: String) {
        let isNew = !read.contains(id)
        guard isNew || history[id]?.isRead == false else { return }
        if isNew { context.insert(ReadCVE(id)) }
        history[id]?.isRead = true
        if save() { read.insert(id) }
    }

    func markAllRead() {
        var changed = false
        for record in history.values where !record.isRead {
            record.isRead = true
            if !read.contains(record.cveId) {
                context.insert(ReadCVE(record.cveId))
                read.insert(record.cveId)
            }
            changed = true
        }
        if changed { _ = save() }
    }

    func removeNotice(_ id: String) {
        guard let record = history[id] else { return }
        context.delete(record)
        if save() { history.removeValue(forKey: id) }
    }

    func receive(_ notice: PushNotice, opened: Bool) {
        if history[notice.id] == nil {
            let record = NotificationRecord(notice)
            context.insert(record)
            if save() { history[notice.id] = record }
            log(.notice, cveId: notice.id, cna: notice.cna,
                title: "收到通知 \(notice.id)", detail: notice.summary)
        }
        if opened {
            markRead(notice.id)
            pushed = notice
        }
    }

    func toggleFollow(_ shortName: String, name: String = "") {
        let short = shortName.trimmingCharacters(in: .whitespacesAndNewlines)
        let key = short
        guard !key.isEmpty else { return }
        let previous = follows[key]
        var newCNA: FollowedCNA?
        if let previous {
            context.delete(previous)
        } else {
            let cna = FollowedCNA(short, name: name)
            context.insert(cna)
            newCNA = cna
        }
        if settings.notificationsEnabled { settings.needsSync = true }
        if save() {
            follows[key] = newCNA
            if settings.notificationsEnabled { subscriptionChanged?() }
            if newCNA != nil {
                log(.follow, cna: key, title: "关注 CNA \(key)")
            } else {
                log(.unfollow, cna: key, title: "取消关注 CNA \(key)")
            }
        }
    }

    func setNotifications(_ enabled: Bool) {
        settings.notificationsEnabled = enabled
        settings.needsSync = !settings.workerOrigin.isEmpty
        if save() { subscriptionChanged?() }
    }

    func saveRules() {
        if settings.notificationsEnabled { settings.needsSync = true }
        if save() {
            if settings.notificationsEnabled { subscriptionChanged?() }
            log(.rule, title: "更新通知规则",
                detail: "全局 CVSS 下限 \(settings.minimumScore)，仅 KEV \(settings.kevOnly ? "开" : "关")")
        }
    }

    func translation(for id: String, source: String) -> String? {
        translations[CachedTranslation.key(id: id, source: source)]
    }

    func cacheTranslation(id: String, source: String, text: String) {
        let key = CachedTranslation.key(id: id, source: source)
        let now = Date()
        if let record = translationRecords[key] {
            record.text = text
            record.savedAt = now
        } else {
            let record = CachedTranslation(key: key, cveId: id, text: text)
            context.insert(record)
            translationRecords[key] = record
        }
        if save() {
            translations[key] = text
        } else {
            // The context was rolled back; rebuild the in-memory view of it.
            translationRecords.removeAll()
            translations.removeAll()
            if let items = try? context.fetch(FetchDescriptor<CachedTranslation>()) {
                for item in items {
                    translationRecords[item.key] = item
                    translations[item.key] = item.text
                }
            }
        }
    }

    func subscription(token: String?) -> Subscription {
        let quiet = Subscription.Quiet(start: settings.quietStart, end: settings.quietEnd,
                                       timeZone: settings.quietTimeZone)
        let rules = follows.values.map {
            Subscription.Rule(cna: $0.shortName, minimumScore: $0.minimumScore, kevOnly: $0.kevOnly, muted: $0.muted)
        }
        return Subscription(enabled: settings.notificationsEnabled, deviceToken: token,
                            cnas: follows.values.map(\.shortName), minimumScore: settings.minimumScore,
                            kevOnly: settings.kevOnly, quiet: settings.quietEnabled ? quiet : nil, rules: rules)
    }

    // MARK: - Backup

    func exportBackup() throws -> Data {
        let favorites = stored.values.filter { $0.favoriteAt != nil }.map { record in
            BackupFavorite(cveId: record.cveId, snapshot: record.snapshot,
                           favoriteAt: record.favoriteAt ?? record.savedAt,
                           tags: record.tags, note: record.note)
        }.sorted { $0.cveId < $1.cveId }
        let follows = follows.values.map { cna in
            BackupFollow(shortName: cna.shortName, name: cna.name, minimumScore: cna.minimumScore,
                         kevOnly: cna.kevOnly, muted: cna.muted)
        }.sorted { $0.shortName < $1.shortName }
        let settingsBackup = BackupSettings(minimumScore: settings.minimumScore, kevOnly: settings.kevOnly,
                                            quietEnabled: settings.quietEnabled, quietStart: settings.quietStart,
                                            quietEnd: settings.quietEnd, quietTimeZone: settings.quietTimeZone,
                                            autoTranslate: settings.autoTranslate)
        let activityBackup = activity.map { item in
            BackupActivity(at: item.at, kind: item.kind, cveId: item.cveId, cna: item.cna,
                           title: item.title, detail: item.detail)
        }
        let noticeBackup = history.values.map { item in
            BackupNotification(cveId: item.cveId, cna: item.cna, summary: item.summary,
                               severity: item.severity, receivedAt: item.receivedAt, isRead: item.isRead)
        }.sorted { $0.receivedAt > $1.receivedAt }
        let revisionBackup = revisions.values.flatMap { $0 }.map { item in
            BackupRevision(key: item.key, cveId: item.cveId, capturedAt: item.capturedAt,
                           revision: item.revision, digest: item.digest, changed: item.changed,
                           snapshot: item.snapshot)
        }.sorted { $0.capturedAt > $1.capturedAt }
        let searchBackup = searches.map { BackupSearch(term: $0.term, at: $0.at, count: $0.count) }
        let bundle = BackupBundle(schemaVersion: 2, exportedAt: Date(), favorites: favorites,
                                  follows: follows, settings: settingsBackup, activity: activityBackup,
                                  notifications: noticeBackup, revisions: revisionBackup, searches: searchBackup)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(bundle)
    }

    func writeBackupFile() throws -> URL {
        let data = try exportBackup()
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("cveintel-backup.json")
        try data.write(to: url, options: .atomic)
        return url
    }

    @discardableResult
    func importBackup(_ data: Data) throws -> String {
        guard data.count <= 100_000_000 else { throw BackupError.tooLarge }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let bundle = try decoder.decode(BackupBundle.self, from: data)
        guard (1...2).contains(bundle.schemaVersion) else { throw BackupError.unsupported }

        var addedFavorites = 0, updatedFavorites = 0, addedFollows = 0, importedActivity = 0
        var importedNotices = 0, importedRevisions = 0, importedSearches = 0

        for item in bundle.favorites {
            guard CVE.isValidID(item.cveId), !item.snapshot.isEmpty,
                  let decoded = try? JSONDecoder().decode(CVE.self, from: item.snapshot) else { continue }
            if let existing = stored[item.cveId] {
                let incoming = decoded.updated ?? item.favoriteAt
                let current = existing.value?.updated ?? existing.savedAt
                if incoming > current {
                    existing.snapshot = item.snapshot
                    existing.savedAt = Date()
                    updatedFavorites += 1
                }
                if existing.favoriteAt == nil {
                    existing.favoriteAt = item.favoriteAt
                    addedFavorites += 1
                }
                if existing.tags.isEmpty { existing.tags = item.tags }
                if existing.note.isEmpty { existing.note = item.note }
            } else {
                let record = StoredCVE(id: item.cveId, snapshot: item.snapshot)
                record.favoriteAt = item.favoriteAt
                record.tags = item.tags
                record.note = item.note
                context.insert(record)
                stored[item.cveId] = record
                addedFavorites += 1
            }
        }

        for item in bundle.follows {
            let key = item.shortName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.isEmpty else { continue }
            if let existing = follows[key] {
                if existing.name.isEmpty { existing.name = item.name }
                existing.minimumScore = item.minimumScore
                existing.kevOnly = item.kevOnly
                existing.muted = item.muted
            } else {
                let cna = FollowedCNA(key, name: item.name)
                cna.minimumScore = item.minimumScore
                cna.kevOnly = item.kevOnly
                cna.muted = item.muted
                context.insert(cna)
                follows[key] = cna
                addedFollows += 1
            }
        }

        let incomingSettings = bundle.settings
        settings.minimumScore = incomingSettings.minimumScore
        settings.kevOnly = incomingSettings.kevOnly
        settings.quietEnabled = incomingSettings.quietEnabled
        settings.quietStart = incomingSettings.quietStart
        settings.quietEnd = incomingSettings.quietEnd
        settings.quietTimeZone = incomingSettings.quietTimeZone
        settings.autoTranslate = incomingSettings.autoTranslate
        if settings.notificationsEnabled { settings.needsSync = true }

        var seen = Set(activity.map { "\($0.at.timeIntervalSince1970)#\($0.title)" })
        for item in bundle.activity {
            let key = "\(item.at.timeIntervalSince1970)#\(item.title)"
            guard seen.insert(key).inserted else { continue }
            let record = ActivityRecord(kind: ActivityKind(rawValue: item.kind) ?? .other,
                                        cveId: item.cveId, cna: item.cna, title: item.title, detail: item.detail)
            record.at = item.at
            context.insert(record)
            activity.append(record)
            importedActivity += 1
        }
        activity.sort { $0.at > $1.at }

        for item in bundle.notifications where CVE.isValidID(item.cveId) {
            if let existing = history[item.cveId] {
                if !existing.isRead && item.isRead {
                    existing.isRead = true
                    if read.insert(item.cveId).inserted { context.insert(ReadCVE(item.cveId)) }
                }
            } else {
                let record = NotificationRecord(cveId: item.cveId, cna: item.cna, summary: item.summary,
                                                severity: item.severity, receivedAt: item.receivedAt,
                                                isRead: item.isRead)
                context.insert(record)
                history[item.cveId] = record
                if item.isRead, read.insert(item.cveId).inserted {
                    context.insert(ReadCVE(item.cveId))
                }
                importedNotices += 1
            }
        }

        for item in bundle.revisions where CVE.isValidID(item.cveId) && !item.snapshot.isEmpty {
            guard !revisionKeys.contains(item.key) else { continue }
            let revision = SnapshotRevision(key: item.key, cveId: item.cveId, revision: item.revision,
                                            digest: item.digest, changed: item.changed,
                                            snapshot: item.snapshot, capturedAt: item.capturedAt)
            context.insert(revision)
            revisionKeys.insert(item.key)
            revisions[item.cveId, default: []].append(revision)
            importedRevisions += 1
        }
        for key in revisions.keys {
            revisions[key]?.sort { $0.capturedAt > $1.capturedAt }
        }

        for item in bundle.searches {
            let term = item.term.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !term.isEmpty else { continue }
            let key = term.lowercased()
            if let existing = searches.first(where: { $0.key == key }) {
                if item.at > existing.at {
                    existing.at = item.at
                    existing.count = max(existing.count, item.count)
                }
            } else {
                let record = SearchRecord(term: term, at: item.at, count: max(item.count, 1))
                context.insert(record)
                searches.append(record)
                importedSearches += 1
            }
        }
        searches.sort { $0.at > $1.at }

        guard save() else { return "导入失败：无法保存到本机。" }
        let summary = "收藏新增 \(addedFavorites) 条、更新 \(updatedFavorites) 条；关注新增 \(addedFollows) 个；通知新增 \(importedNotices) 条；快照新增 \(importedRevisions) 版；搜索新增 \(importedSearches) 条；记录新增 \(importedActivity) 条。"
        log(.importData, title: "导入备份", detail: summary)
        return summary
    }
}
