import SwiftUI

private struct CollectionEmptyState: View {
    let symbol: String
    let title: String
    let message: String
    var actionTitle = ""
    var action: (() -> Void)? = nil

    var body: some View {
        ContentUnavailableView {
            VStack(spacing: 16) {
                Image(systemName: symbol)
                    .font(.largeTitle.weight(.medium))
                    .foregroundStyle(Color.intel)
                    .padding(18)
                    .background(Color.intel.opacity(0.1), in: Circle())
                    .accessibilityHidden(true)
                Text(title).font(.title3.bold())
            }
        } description: {
            Text(message).font(.subheadline).foregroundStyle(.secondary)
        } actions: {
            if let action {
                Button(actionTitle, action: action)
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)
            }
        }
        .multilineTextAlignment(.center)
        .padding(.vertical, 20)
        .listRowInsets(EdgeInsets())
        .listRowBackground(Color.clear)
    }
}

struct FavoritesView: View {
    enum FavoriteSort: String, CaseIterable, Identifiable {
        case recent = "最近收藏", risk = "风险优先", score = "CVSS 最高", published = "最新发布"
        var id: String { rawValue }
    }

    @Environment(Library.self) private var library
    @State private var query = ""
    @State private var sort: FavoriteSort = .recent
    @State private var kevOnly = false
    @State private var tag: String?

    private var word: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var favoriteRecords: [StoredCVE] {
        library.stored.values.filter { $0.favoriteAt != nil }
    }
    private var allItems: [CVE] { favoriteRecords.compactMap(\.value) }
    private var allTags: [String] {
        var seen = Set<String>()
        var result: [String] = []
        for record in favoriteRecords {
            for value in record.tags.tagList where seen.insert(value.lowercased()).inserted {
                result.append(value)
            }
        }
        return result.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    private var entries: [CVE] {
        let term = word
        let selectedTag = tag
        let records = favoriteRecords.sorted { ($0.favoriteAt ?? .distantPast) > ($1.favoriteAt ?? .distantPast) }
        let filtered = records.compactMap { record -> CVE? in
            guard let item = record.value, !kevOnly || item.kev == true else { return nil }
            if let selectedTag,
               !record.tags.tagList.contains(where: { $0.caseInsensitiveCompare(selectedTag) == .orderedSame }) {
                return nil
            }
            guard term.isEmpty || item.matches(term) || record.tags.localizedCaseInsensitiveContains(term)
                    || record.note.localizedCaseInsensitiveContains(term) else { return nil }
            return item
        }
        switch sort {
        case .recent:
            return filtered
        case .risk:
            let follows = Set(library.follows.keys)
            return filtered.sorted {
                let left = Risk.priority(cvss: $0.cvss, kev: $0.kev, epss: $0.epss,
                                         followed: follows.contains($0.cna), published: $0.published)
                let right = Risk.priority(cvss: $1.cvss, kev: $1.kev, epss: $1.epss,
                                          followed: follows.contains($1.cna), published: $1.published)
                return left > right
            }
        case .score:
            return filtered.sorted { ($0.cvss ?? -1) > ($1.cvss ?? -1) }
        case .published:
            return filtered.sorted { ($0.published ?? .distantPast) > ($1.published ?? .distantPast) }
        }
    }

    var body: some View {
        let items = entries
        let all = allItems
        List {
            if !all.isEmpty {
                summaryCard(all)
                    .listRowInsets(EdgeInsets(top: 8, leading: 16, bottom: 4, trailing: 16))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                if !allTags.isEmpty { tagRow }
            }
            if items.isEmpty {
                if !word.isEmpty || kevOnly || tag != nil {
                    CollectionEmptyState(
                        symbol: "magnifyingglass", title: "没有匹配的收藏",
                        message: kevOnly ? "当前只显示 CISA 已知遭利用漏洞目录（KEV）收录的收藏。" : "试试其他 CVE 编号、标签或备注。",
                        actionTitle: "显示全部收藏"
                    ) {
                        query = ""
                        kevOnly = false
                        tag = nil
                    }
                } else {
                    CollectionEmptyState(
                        symbol: "bookmark", title: "还没有收藏",
                        message: "在漏洞列表向左滑动，或轻点详情页的书签。收藏后，断网也能查看详情。"
                    )
                }
            } else {
                Section {
                    ForEach(items) { item in
                        CVELink(item: item, metadata: library.stored[item.id]?.tags ?? "")
                    }
                } header: {
                    let count = Label("离线可读 · \(items.count) 条", systemImage: "arrow.down.circle.fill")
                        .foregroundStyle(Color.intel)
                    let sorting = Text(kevOnly ? "仅 KEV · \(sort.rawValue)" : sort.rawValue)
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 8) {
                            count.fixedSize()
                            Spacer(minLength: 0)
                            sorting.fixedSize()
                        }
                        VStack(alignment: .leading, spacing: 4) { count; sorting }
                    }
                    .textCase(nil)
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(Color.canvas)
        .scrollDismissesKeyboard(.interactively)
        .navigationTitle("收藏")
        .navigationDestination(for: CVEDestination.self) { $0.detail }
        .searchable(text: $query, prompt: "搜索漏洞、标签或备注")
        .toolbar {
            Menu {
                Picker("排序", selection: $sort) {
                    ForEach(FavoriteSort.allCases) { option in
                        Text(option.rawValue).tag(option)
                    }
                }
                Toggle("仅显示 KEV 收录项", isOn: $kevOnly)
            } label: {
                Image(systemName: kevOnly ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
                    .accessibilityLabel("排序与筛选")
                    .accessibilityValue(kevOnly ? "\(sort.rawValue)，仅显示 KEV 收录项" : sort.rawValue)
            }
        }
    }

    private func summaryCard(_ items: [CVE]) -> some View {
        let p0 = items.filter { $0.riskTier == .p0 }.count
        let p1 = items.filter { $0.riskTier == .p1 }.count
        let kev = items.filter { $0.kev == true }.count
        let columns = Array(repeating: GridItem(.flexible(), spacing: 8), count: 2)
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("收藏概览", systemImage: "bookmark.fill")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.intel)
                Spacer()
                Text("离线可读").font(.caption).foregroundStyle(.secondary)
            }
            LazyVGrid(columns: columns, spacing: 8) {
                StatTile(value: "\(items.count)", label: "收藏总数", tint: .intel, icon: "bookmark")
                StatTile(value: "\(p0)", label: "立即处置", tint: RiskTier.p0.tint, icon: RiskTier.p0.icon)
                StatTile(value: "\(p1)", label: "重点关注", tint: RiskTier.p1.tint, icon: RiskTier.p1.icon)
                StatTile(value: "\(kev)", label: "KEV 收录", tint: Severity.critical.tint, icon: "bolt.fill")
            }
        }
        .padding(14)
        .card()
    }

    private var tagRow: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                FilterChip(title: "全部标签", selected: tag == nil) { tag = nil }
                ForEach(allTags, id: \.self) { value in
                    FilterChip(title: value, icon: "tag", selected: tag == value) {
                        tag = tag == value ? nil : value
                    }
                }
            }
            .padding(.vertical, 4)
            .padding(.horizontal, 2)
        }
        .listRowInsets(EdgeInsets(top: 0, leading: 16, bottom: 0, trailing: 16))
        .listRowBackground(Color.clear)
        .listRowSeparator(.hidden)
    }
}

struct DirectoryView: View {
    @Environment(Library.self) private var library
    @State private var query = ""
    @State private var following = false
    @State private var entries: [CNA] = []
    @State private var loading = false
    @State private var failure: String?
    @State private var selected: CNA?

    private var word: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var results: [CNA] {
        let source: [CNA]
        if following {
            let names = Dictionary(uniqueKeysWithValues: entries.map { ($0.id, $0) })
            source = library.follows.values.sorted { $0.followedAt > $1.followedAt }.map {
                names[$0.key] ?? CNA(shortName: $0.shortName, name: $0.name)
            }
        } else {
            source = entries
        }
        let term = word
        guard !term.isEmpty else { return source }
        return source.filter {
            $0.shortName.localizedCaseInsensitiveContains(term) || $0.name.localizedCaseInsensitiveContains(term)
        }
    }

    var body: some View {
        let values = results
        List {
            Picker("目录范围", selection: $following) {
                Text("全部 CNA").tag(false)
                Text("已关注 \(library.follows.count)").tag(true)
            }
            .pickerStyle(.segmented)
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets(top: 4, leading: 16, bottom: 4, trailing: 16))

            if !following {
                if let failure {
                    RetryRow(message: "无法更新目录。\(failure)") { Task { await reload() } }
                } else if loading && entries.isEmpty {
                    ProgressView("正在获取 CNA 目录")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 32)
                        .listRowBackground(Color.clear)
                }
            }

            if !values.isEmpty {
                Section {
                    ForEach(values) { cna in
                        PublisherRow(cna: cna) { selected = cna }
                    }
                } header: {
                    HStack {
                        Text("\(values.count) 家发布机构")
                        Spacer()
                        if following { Text("最近关注优先") }
                    }
                } footer: {
                    subscriptionNote
                }
            } else if following && library.follows.isEmpty {
                CollectionEmptyState(
                    symbol: "building.2", title: "还没有关注的机构",
                    message: "在目录中轻点“关注”，就能在这里快速找到该机构发布的漏洞。",
                    actionTitle: "浏览全部 CNA"
                ) {
                    query = ""
                    following = false
                }
            } else if !word.isEmpty && (following || (!loading && failure == nil)) {
                CollectionEmptyState(
                    symbol: "magnifyingglass", title: "没有匹配的机构",
                    message: following ? "试试在全部 CNA 中搜索机构名称或简称。" : "试试其他机构名称或简称。",
                    actionTitle: following ? "搜索全部 CNA" : "清除搜索"
                ) {
                    if following { following = false } else { query = "" }
                }
            } else if !following && !loading && failure == nil {
                CollectionEmptyState(symbol: "building.2", title: "目录暂时为空", message: "请稍后下拉刷新。")
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(Color.canvas)
        .listSectionSpacing(16)
        .scrollDismissesKeyboard(.interactively)
        .navigationTitle("CNA 目录")
        .navigationDestination(item: $selected) { cna in FeedView(cna: cna) }
        .searchable(text: $query, prompt: "机构名称或简称")
        .task { if entries.isEmpty { await reload() } }
        .refreshable { await reload() }
    }

    @ViewBuilder private var subscriptionNote: some View {
#if PERSONAL_TEAM
        Text("关注保存在本机。个人签名版不支持远程推送。")
#else
        if !library.settings.notificationsEnabled {
            Text("关注保存在本机。可在设置中开启新漏洞通知。")
        } else if library.settings.needsSync {
            Text("关注变更尚未同步到监控服务，请在设置中检查。")
        }
#endif
    }

    @MainActor private func reload() async {
        guard !loading else { return }
        loading = true
        failure = nil
        defer { loading = false }
        do { entries = try await library.provider.directory() }
        catch { if !Task.isCancelled { failure = error.localizedDescription } }
    }
}

private struct PublisherRow: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    let cna: CNA
    let open: () -> Void

    var body: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 10))
            : AnyLayout(HStackLayout(spacing: 16))
        layout {
            // Keep the detail and follow actions independent inside a List row.
            Button(action: open) {
                HStack(spacing: 12) {
                    Text(String(cna.shortName.prefix(2)).uppercased())
                        .font(.system(.caption, design: .rounded, weight: .bold))
                        .foregroundStyle(Color.intel)
                        .frame(width: 36, height: 36)
                        .background(Color.intel.opacity(0.1), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(cna.shortName).font(.body.weight(.semibold))
                        if !cna.name.isEmpty && cna.name != cna.shortName {
                            Text(cna.name)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                                .lineLimit(typeSize.isAccessibilitySize ? nil : 2)
                        }
                    }
                    Spacer(minLength: 0)
                    Image(systemName: "chevron.forward")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                }
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint("查看该机构发布的漏洞")
            FollowButton(shortName: cna.shortName, name: cna.name)
        }
        .padding(.vertical, 2)
    }
}

struct HistoryView: View {
    @Environment(Library.self) private var library
    @Environment(\.calendar) private var calendar
    @State private var scope: HistoryScope = .all
    @State private var query = ""

    enum HistoryScope: String, CaseIterable, Identifiable {
        case all = "全部"
        case unread = "未读"
        case focus = "严重高危"
        var id: String { rawValue }
    }

    private var word: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var emptyMessage: String {
#if PERSONAL_TEAM
        "个人签名版不支持远程推送。可在 CNA 目录中查看已关注机构的最新漏洞。"
#else
        if library.follows.isEmpty { return "先在 CNA 目录中关注发布机构，再到设置中开启通知。" }
        if !library.settings.notificationsEnabled { return "在设置中开启通知，即可接收已关注机构的新漏洞提醒。" }
        return "已关注机构的新漏洞提醒会保存在这里。打开提醒后，详情可离线查看。"
#endif
    }

    private var filtered: [NotificationRecord] {
        let term = word
        return library.history.values.filter { record in
            let matchesScope: Bool
            switch scope {
            case .all: matchesScope = true
            case .unread: matchesScope = !record.isRead
            case .focus:
                let band = Severity(record.severity)
                matchesScope = band == .critical || band == .high
            }
            guard matchesScope else { return false }
            guard !term.isEmpty else { return true }
            return record.cveId.localizedCaseInsensitiveContains(term)
                || record.cna.localizedCaseInsensitiveContains(term)
                || record.summary.localizedCaseInsensitiveContains(term)
        }.sorted { $0.receivedAt > $1.receivedAt }
    }

    private func dayTitle(_ day: Date) -> String {
        if calendar.isDateInToday(day) { return "今天" }
        if calendar.isDateInYesterday(day) { return "昨天" }
        return day.formatted(.dateTime.year().month().day())
    }

    var body: some View {
        let entries = filtered
        let groups = Dictionary(grouping: entries) { calendar.startOfDay(for: $0.receivedAt) }
        let days = groups.keys.sorted(by: >)
        let unreadTotal = library.history.values.filter { !$0.isRead }.count
        List {
            if !library.history.isEmpty {
                HStack(spacing: 8) {
                    StatTile(value: "\(library.history.count)", label: "通知总数", tint: .intel, icon: "bell")
                    StatTile(value: "\(unreadTotal)", label: "未读", tint: Severity.high.tint, icon: "envelope.badge")
                    StatTile(value: "\(library.history.values.filter { Severity($0.severity) == .critical || Severity($0.severity) == .high }.count)",
                             label: "严重高危", tint: Severity.critical.tint, icon: "exclamationmark.triangle.fill")
                }
                .listRowInsets(EdgeInsets(top: 8, leading: 16, bottom: 4, trailing: 16))
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
            }
            Picker("范围", selection: $scope) {
                ForEach(HistoryScope.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets(top: 4, leading: 16, bottom: 4, trailing: 16))

            if entries.isEmpty {
                if library.history.isEmpty {
                    CollectionEmptyState(symbol: "bell", title: "还没有通知", message: emptyMessage)
                } else {
                    CollectionEmptyState(symbol: "line.3.horizontal.decrease.circle", title: "没有符合条件的通知",
                                         message: word.isEmpty ? "换个范围看看，或显示全部通知。" : "试试其他编号、CNA 或关键词。",
                                         actionTitle: word.isEmpty ? "显示全部" : "清除搜索") {
                        scope = .all
                        query = ""
                    }
                }
            } else {
                ForEach(days, id: \.self) { day in
                    let records = groups[day] ?? []
                    let unread = records.filter { !$0.isRead }.count
                    Section {
                        ForEach(records, id: \.cveId) { entry in
                            NavigationLink {
                                DetailView(id: entry.cveId, fromNotification: true)
                            } label: {
                                HistoryRow(entry: entry, cached: library.stored[entry.cveId] != nil)
                            }
                            .swipeActions(edge: .trailing) {
                                Button(role: .destructive) {
                                    library.removeNotice(entry.cveId)
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                            }
                        }
                    } header: {
                        HStack {
                            Text(dayTitle(day)).fontWeight(.semibold)
                            Spacer()
                            if unread > 0 {
                                Text("\(unread) 条未读").foregroundStyle(Color.intel)
                            }
                        }
                        .textCase(nil)
                    } footer: {
                        if day == days.last {
                            Text("这里记录已接收、已打开和启动时仍在通知中心的提醒。已从通知中心清除的提醒可能缺失。")
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(Color.canvas)
        .navigationTitle("通知历史")
        .searchable(text: $query, prompt: "搜索编号、CNA 或摘要")
        .toolbar {
            if unreadTotal > 0 {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("全部已读") { library.markAllRead() }
                }
            }
        }
    }
}

private struct HistoryRow: View {
    let entry: NotificationRecord
    let cached: Bool

    var body: some View {
        let band = Severity(entry.severity)
        VStack(alignment: .leading, spacing: 8) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    identifier.fixedSize()
                    Spacer(minLength: 0)
                    badge
                }
                VStack(alignment: .leading, spacing: 6) { identifier; badge }
            }
            if !entry.summary.isEmpty {
                Text(entry.summary)
                    .font(.subheadline)
                    .foregroundStyle(entry.isRead ? Color.secondary : Color.primary)
                    .lineLimit(3)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) {
                    Text(entry.cna).fixedSize()
                    Spacer(minLength: 0)
                    time.fixedSize()
                }
                VStack(alignment: .leading, spacing: 4) { Text(entry.cna); time }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 6)
        .padding(.leading, 11)
        .background(alignment: .leading) {
            Capsule().fill(band.tint.opacity(band == .critical || band == .high ? 0.85 : 0.25))
                .frame(width: 3.5)
        }
        .accessibilityElement(children: .combine)
    }

    private var identifier: some View {
        HStack(spacing: 6) {
            if !entry.isRead {
                Image(systemName: "circle.fill")
                    .font(.system(size: 7))
                    .foregroundStyle(Color.intel)
                    .accessibilityLabel("未读")
            }
            Text(entry.cveId)
                .font(.system(.subheadline, design: .monospaced, weight: .semibold))
        }
    }

    private var badge: some View {
        SeverityBadge(severity: Severity(entry.severity))
    }

    private var time: some View {
        HStack(spacing: 8) {
            if cached {
                Image(systemName: "arrow.down.circle.fill")
                    .foregroundStyle(Color.intel)
                    .accessibilityLabel("详情可离线查看")
            }
            Text(entry.receivedAt, style: .time).monospacedDigit()
        }
    }
}
