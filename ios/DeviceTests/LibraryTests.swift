import XCTest
import SwiftData
@testable import CVEIntel

final class LibraryTests: XCTestCase {
    @MainActor func testStartupRetainsContainerAndSettings() async throws {
        let library = try Library(container: Library.makeContainer(inMemory: true))
        await Task.yield()
        XCTAssertFalse(library.settings.preferCVEServices)
        library.toggleFollow("Example")
        XCTAssertNotNil(library.follows["Example"])
    }

    @MainActor func testOfflineSnapshotAcrossContextsAndRemoval() async throws {
        let container = try Library.makeContainer(inMemory: true)
        let library = try Library(container: container)
        let item = CVE(id: "CVE-2024-1010", summary: "Local copy", cna: "Example", cvss: 7.5)
        library.cache(item)
        XCTAssertTrue(library.stored.isEmpty)
        library.toggleFavorite(item)
        library.annotate(id: item.id, tags: "sample", note: "reviewed")
        library.markRead(item.id)
        let context = ModelContext(container)
        let snapshot = try XCTUnwrap(context.fetch(FetchDescriptor<StoredCVE>()).first)
        XCTAssertEqual(snapshot.value, item)
        XCTAssertEqual(snapshot.tags, "sample")
        XCTAssertEqual(snapshot.note, "reviewed")
        XCTAssertEqual(try context.fetchCount(FetchDescriptor<ReadCVE>()), 1)
        let originalTime = snapshot.savedAt
        library.retainNotificationDetail(item.id)
        library.markWithdrawn(item.id)
        XCTAssertEqual(library.stored[item.id]?.savedAt, originalTime)
        XCTAssertEqual(library.stored[item.id]?.withdrawn, true)
        library.clearNotificationCache()
        library.toggleFavorite(item)
        XCTAssertEqual(try ModelContext(container).fetchCount(FetchDescriptor<StoredCVE>()), 0)
    }

    @MainActor func testHistoryDedupAndCacheOwnership() async throws {
        let container = try Library.makeContainer(inMemory: true)
        let library = try Library(container: container)
        let item = CVE(id: "CVE-2024-1010", cna: "Example")
        let notice = try XCTUnwrap(PushNotice([
            "cveId": item.id, "cna": item.cna, "severity": "HIGH",
            "summary": "Alert", "route": "cveintel://cve/" + item.id
        ], date: Date()))
        library.receive(notice, opened: false)
        XCTAssertNil(library.pushed)
        XCTAssertTrue(library.stored.isEmpty)
        library.receive(notice, opened: true)
        library.receive(notice, opened: false)
        XCTAssertEqual(library.history.count, 1)
        XCTAssertEqual(library.history[item.id]?.isRead, true)
        XCTAssertEqual(library.pushed, notice)
        library.cache(item, fromNotification: true)
        library.toggleFavorite(item)
        library.clearNotificationCache()
        XCTAssertEqual(library.stored[item.id]?.value, item)
        library.cache(item, fromNotification: true)
        library.toggleFavorite(item)
        XCTAssertFalse(library.isFavorite(item.id))
        XCTAssertEqual(library.stored[item.id]?.value, item)
        library.clearNotificationCache()
        XCTAssertTrue(library.stored.isEmpty)
        XCTAssertEqual(library.history.count, 1)
    }

    @MainActor func testChangesOnlySyncWithPermissionAndSurviveReopening() async throws {
        let container = try Library.makeContainer(inMemory: true)
        let library = try Library(container: container)
        var changes = 0
        library.subscriptionChanged = { changes += 1 }
        library.toggleFollow("Snow")
        XCTAssertEqual(changes, 0)
        library.settings.workerOrigin = "https://example.org"
        library.setNotifications(true)
        library.toggleFollow("SNOW")
        library.follows["Snow"]?.muted = true
        library.saveRules()
        XCTAssertEqual(changes, 3)
        let reopened = try Library(container: container)
        XCTAssertTrue(reopened.settings.needsSync)
        XCTAssertEqual(reopened.subscription(token: "abcd").cnas, ["SNOW", "Snow"])
        XCTAssertEqual(reopened.subscription(token: "abcd").rules.first?.muted, true)
        reopened.toggleFollow("SNOW")
        XCTAssertEqual(reopened.follows.count, 1)
        reopened.setNotifications(false)
        XCTAssertTrue(reopened.subscription(token: "abcd").cnas.isEmpty)
    }

    @MainActor func testSearchHistoryAndBackupRoundTrip() async throws {
        let container = try Library.makeContainer(inMemory: true)
        let library = try Library(container: container)
        library.recordSearch("WebKit")
        library.recordSearch("webkit")
        XCTAssertEqual(library.searches.count, 1)
        XCTAssertEqual(library.searches.first?.count, 2)

        var item = CVE(id: "CVE-2024-1020", summary: "First", cna: "Example", cvss: 7.5)
        library.toggleFavorite(item)
        item.cvss = 9.1
        item.kev = true
        item.summary = "Revised"
        item.updated = Date()
        library.cache(item)
        XCTAssertEqual(library.snapshotRevisions(for: item.id).count, 1)
        let notice = try XCTUnwrap(PushNotice([
            "cveId": item.id, "cna": item.cna, "severity": "CRITICAL",
            "summary": "Alert", "route": "cveintel://cve/" + item.id
        ], date: Date()))
        library.receive(notice, opened: false)

        let data = try library.exportBackup()
        let target = try Library(container: Library.makeContainer(inMemory: true))
        let summary = try target.importBackup(data)
        XCTAssertTrue(summary.contains("收藏新增 1 条"))
        XCTAssertTrue(summary.contains("快照新增 1 版"))
        XCTAssertTrue(summary.contains("通知新增 1 条"))
        XCTAssertEqual(target.searches.count, 1)
        XCTAssertEqual(target.history[item.id]?.severity, "CRITICAL")
        XCTAssertEqual(target.snapshotRevisions(for: item.id).count, 1)
        XCTAssertEqual(target.activity.filter { $0.value == .escalated }.count, 1)
        XCTAssertTrue(target.isFavorite(item.id))

        target.clearSearches()
        XCTAssertTrue(target.searches.isEmpty)
    }
}
