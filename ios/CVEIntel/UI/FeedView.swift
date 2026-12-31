import SwiftUI

struct FeedView: View {
    @Environment(Library.self) private var library
    var search = false
    var cna: CNA?
    private let initialQuery: String
    @State private var query: String
    @State private var submitted = ""
    @State private var filter: FeedFilter
    @State private var showTextFilter = false
    @State private var searchResults = FeedSession()
    @State private var searchTask: Task<Void, Never>?

    init(search: Bool = false, cna: CNA? = nil, initialQuery: String = "") {
        self.search = search
        self.cna = cna
        self.initialQuery = initialQuery
        // The home feed opens on the focused view: critical and high only, risk first.
        let focused = cna == nil && !search
        _filter = State(initialValue: FeedFilter(order: focused ? .risk : .published, focus: focused))
        _query = State(initialValue: initialQuery)
    }

    private var session: FeedSession { search ? searchResults : library.latest }
    private var pages: FeedPages { session.preview ?? session.pages }
    private var home: Bool { cna == nil && !search }
    private var waiting: Bool { pages.items.isEmpty && session.loading && session.error == nil }
    private var term: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var browsing: Bool { !search || (!submitted.isEmpty && submitted == term) }
    private var candidates: [CVE] {
        guard let cna else { return pages.items }
        return pages.items.filter { $0.cna == cna.id }
    }
    private var visible: [CVE] {
        filter.apply(to: candidates, follows: Set(library.follows.keys), read: library.read)
    }
    private var focusedCount: Int { candidates.filter { $0.riskTier.focused }.count }
    private var unreadNotices: Int { library.history.values.filter { !$0.isRead }.count }
    private var localMatches: [CVE] {
        guard cna != nil || (search && !term.isEmpty) else { return [] }
        let remote = Set(pages.items.map(\.id))
        var available = library.stored.values.compactMap(\.value)
        if search { available += library.latest.pages.items }
        var seen = remote
        let results = available.filter { item in
            guard seen.insert(item.id).inserted else { return false }
            if let cna { return item.cna == cna.id }
            return item.matches(term)
        }
        return filter.apply(to: results, follows: Set(library.follows.keys), read: library.read)
    }

    var body: some View {
        Group {
            if search {
                list.searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always),
                                prompt: "CVE 编号、CWE 或关键词")
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .onSubmit(of: .search) { submit() }
                    .onChange(of: query) { _, _ in
                        if term != submitted { reset() }
                    }
                    .onAppear {
                        if !initialQuery.isEmpty, submitted.isEmpty, term == initialQuery { submit() }
                    }
            } else {
                list.onAppear {
                    if session.refreshed == nil, !session.loading { Task { await load(0) } }
                }
            }
        }
        .navigationTitle(cna?.shortName ?? (search ? "搜索" : "漏洞情报"))
        .navigationBarTitleDisplayMode(home ? .inline : .large)
        .navigationDestination(for: CVEDestination.self) { $0.detail }
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                filters
                if home {
                    NavigationLink {
                        StatsView()
                    } label: {
                        Image(systemName: "chart.bar.xaxis")
                            .accessibilityLabel("统计看板")
                    }
                    NavigationLink {
                        HistoryView()
                    } label: {
                        Image(systemName: unreadNotices > 0 ? "bell.badge.fill" : "bell")
                            .accessibilityLabel("通知历史")
                    }
                }
            }
        }
    }

    private var list: some View {
        let items = visible
        let local = localMatches
        return List {
            if let cna { cnaHeader(cna) }
            if home {
                RiskOverview(items: pages.items, selected: $filter.severity, tier: $filter.tier,
                             busy: session.loading, pending: session.provisional.count,
                             refreshed: session.refreshed, failed: session.error != nil,
                             unread: unreadNotices)
                    .listRowInsets(EdgeInsets(top: 8, leading: 16, bottom: 6, trailing: 16))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
            }
            if search && !browsing {
                searchHome
            }
            if !local.isEmpty {
                Section {
                    ForEach(local) { item in CVELink(item: item) }
                } header: {
                    sectionHeader("本地匹配 · \(local.count) 条") { EmptyView() }
                }
            }
            if browsing {
                if cna == nil { quickFilters }
                if showTextFilter {
                    HStack {
                        TextField("在已加载数据中筛选 CNA、产品、CWE", text: $filter.term)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                        Button {
                            filter.term = ""
                            showTextFilter = false
                        } label: {
                            Image(systemName: "xmark.circle.fill").accessibilityLabel("清除文字筛选")
                        }.buttonStyle(.plain)
                    }
                }
                Section {
                    ForEach(items) { item in
                        CVELink(item: item, provisional: session.provisional.contains(item.id))
                    }
                    if items.isEmpty && !session.loading && session.error == nil && session.refreshed != nil {
                        ContentUnavailableView(
                            filter.narrowed ? "暂无符合条件的记录" : "未找到记录",
                            systemImage: "text.magnifyingglass",
                            description: Text(emptyHint)
                        )
                        if filter.focus && !filter.active {
                            Button("查看全部等级") { filter.focus = false }
                        } else if filter.active {
                            Button("清除筛选") { clearFilters() }
                        }
                    }
                    if let error = session.error {
                        RetryRow(message: error) { Task { await load(session.failedOffset) } }
                    } else if waiting && local.isEmpty && cna == nil {
                        ForEach(0..<3, id: \.self) { _ in FeedPlaceholder() }
                    } else if session.loading {
                        HStack {
                            Spacer()
                            ProgressView().controlSize(.small)
                            Text(progressText).font(.footnote).foregroundStyle(.secondary)
                            Spacer()
                        }.padding(.vertical, 10)
                    } else if let next = pages.next {
                        Button { Task { await load(next) } } label: {
                            Label("加载更多", systemImage: "chevron.down").frame(maxWidth: .infinity)
                        }
                    }
                } header: {
                    sectionHeader(waiting ? progressText : "\(filter.order.rawValue) · \(items.count) 条") {
                        headerTrailing
                    }
                } footer: {
                    if !pages.items.isEmpty {
                        Text("筛选和排序适用于已加载的 \(pages.items.count) 条记录。\(search ? "关键词结果由 NVD 提供。" : "")")
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(Color.canvas)
        .listSectionSpacing(14)
        .scrollDismissesKeyboard(.interactively)
        .refreshable { await refresh() }
    }

    @ViewBuilder private var headerTrailing: some View {
        if home && filter.active {
            Button("清除筛选") { clearFilters() }
        } else if !home, let refreshed = session.refreshed {
            Text(refreshed, style: .time)
        }
    }

    private func sectionHeader<Trailing: View>(_ title: String,
                                               @ViewBuilder trailing: () -> Trailing) -> some View {
        HStack {
            Text(title)
            Spacer()
            trailing()
        }
        .textCase(nil)
    }

    @ViewBuilder private var searchHome: some View {
        if term.isEmpty {
            if !library.searches.isEmpty {
                Section {
                    ForEach(Array(library.searches.prefix(8)), id: \.key) { record in
                        Button {
                            query = record.term
                            submit()
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: "clock.arrow.circlepath")
                                    .foregroundStyle(Color.intel)
                                    .frame(width: 24)
                                Text(record.term)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                Spacer(minLength: 6)
                                Text("\(record.count) 次")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 2)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .swipeActions(edge: .trailing) {
                            Button(role: .destructive) {
                                library.removeSearch(record)
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                        }
                    }
                    if library.searches.count > 8 {
                        NavigationLink {
                            SearchHistoryView()
                        } label: {
                            LabeledContent("全部搜索历史", value: "\(library.searches.count) 条")
                        }
                    }
                } header: {
                    HStack {
                        Text("最近搜索")
                        Spacer()
                        Button("清除") { library.clearSearches() }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Color.intel)
                    }
                    .textCase(nil)
                }
            }
            Section {
                suggestion("CVE 编号", "CVE-2024-3094", "number")
                suggestion("弱点分类", "CWE-79", "square.stack.3d.up")
                suggestion("厂商或产品", "WebKit", "shippingbox")
            } header: {
                Text("搜索示例")
            } footer: {
                Label("输入时先查本机收藏、通知缓存和已加载的情报。提交后才会在线搜索。",
                      systemImage: "lock")
            }
        } else {
            Button { submit() } label: {
                Label("在线搜索“\(term)”", systemImage: "magnifyingglass")
            }
        }
    }

    private func suggestion(_ title: String, _ value: String, _ icon: String) -> some View {
        Button { query = value } label: {
            HStack(spacing: 12) {
                Image(systemName: icon)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.intel)
                    .frame(width: 32, height: 32)
                    .background(Color.intel.opacity(0.1), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                VStack(alignment: .leading, spacing: 3) {
                    Text(value).font(.headline.monospaced()).foregroundStyle(.primary)
                    Text(title).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: "arrow.up.left").foregroundStyle(.secondary)
            }
            .padding(.vertical, 5)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var progressText: String {
        if waiting { return search ? "正在搜索" : "正在获取最新情报" }
        if session.preview == nil { return "正在更新" }
        return session.provisional.isEmpty ? "正在补充情报" : "正在核对 CVE 记录"
    }

    private var emptyHint: String {
        if pages.next != nil { return "已加载的记录中没有匹配项。可继续加载下一页。" }
        if filter.focus && !filter.active { return "当前只看严重和高危。可切换到全部等级，或下拉刷新。" }
        if cna != nil { return "近期新增记录中暂未找到该 CNA 发布的漏洞。" }
        return search ? "请尝试完整的 CVE 编号或英文关键词。" : "下拉刷新以查看最新情报。"
    }

    private func cnaHeader(_ cna: CNA) -> some View {
        Section {
            VStack(alignment: .leading, spacing: 12) {
                Text(cna.name.isEmpty ? cna.shortName : cna.name).font(.headline)
                HStack {
                    FollowButton(shortName: cna.shortName, name: cna.name)
                    Spacer()
                    if let date = candidates.compactMap(\.published).max() {
                        Text("最近发布 \(date.formatted(date: .abbreviated, time: .omitted))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
#if !PERSONAL_TEAM
                if let follow = library.follows[cna.id] {
                    NavigationLink { NotificationRulesView(cna: follow) } label: {
                        Label(follow.muted ? "已静音 · 通知条件" : "通知条件", systemImage: follow.muted ? "bell.slash" : "bell")
                            .font(.subheadline)
                    }
                }
#endif
            }.padding(.vertical, 4)
        } footer: {
            Text("仅统计已加载的近期新增 CVE。")
        }
    }

    private var quickFilters: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                if home {
                    FilterChip(title: "重点 \(focusedCount)", icon: "exclamationmark.triangle.fill",
                               selected: filter.focus, tint: Severity.critical.tint) { filter.focus.toggle() }
                    FilterChip(title: "全部", selected: !filter.focus && !filter.active) { showAll() }
                } else {
                    FilterChip(title: "全部", selected: !filter.active) { clearFilters() }
                }
                FilterChip(title: "KEV", icon: "bolt.fill", selected: filter.kevOnly,
                           tint: Severity.high.tint) { filter.kevOnly.toggle() }
                if !search {
                    FilterChip(title: "已关注", icon: "star", selected: filter.following) { filter.following.toggle() }
                }
                FilterChip(title: "未读", icon: "envelope", selected: filter.unread) { filter.unread.toggle() }
                if let tier = filter.tier {
                    FilterChip(title: "\(tier.badge) \(tier.title) ×", selected: true, tint: tier.tint) {
                        filter.tier = nil
                    }
                }
                if let band = filter.severity {
                    FilterChip(title: band.title + " ×", selected: true, tint: band.tint) {
                        filter.severity = nil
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

    private var defaultFilter: FeedFilter {
        let focused = cna == nil && !search
        return FeedFilter(order: focused ? .risk : .published, focus: focused)
    }

    private func clearFilters() {
        filter = FeedFilter(order: filter.order, focus: filter.focus)
        showTextFilter = false
    }

    private func showAll() {
        filter = FeedFilter(order: filter.order, focus: false)
        showTextFilter = false
    }

    private var filters: some View {
        Menu {
            Picker("排序", selection: $filter.order) {
                ForEach(FeedOrder.allCases) { order in Text(order.rawValue).tag(order) }
            }
            Picker("处置优先级", selection: $filter.tier) {
                Text("全部优先级").tag(nil as RiskTier?)
                ForEach(RiskTier.allCases, id: \.self) { tier in
                    Text("\(tier.badge) \(tier.title)").tag(Optional(tier))
                }
            }
            Picker("严重性", selection: $filter.severity) {
                Text("全部等级").tag(nil as Severity?)
                ForEach(Severity.allCases) { band in Text(band.title).tag(Optional(band)) }
            }.pickerStyle(.menu)
            Toggle("仅 KEV", isOn: $filter.kevOnly)
            if !search && cna == nil { Toggle("仅已关注 CNA", isOn: $filter.following) }
            Toggle("仅未读", isOn: $filter.unread)
            Button("按 CNA、厂商、产品或 CWE 筛选") { showTextFilter = true }
            Button("重置") { filter = defaultFilter; showTextFilter = false }
        } label: {
            Image(systemName: filter.active ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
                .accessibilityLabel("排序与筛选")
        }
    }

    private func reset() {
        searchTask?.cancel()
        searchTask = nil
        submitted = ""
        searchResults = FeedSession()
    }

    @MainActor private func refresh() async {
        if browsing && !session.loading { await load(0) }
    }

    private func submit() {
        guard !term.isEmpty else { return }
        library.recordSearch(term)
        reset()
        submitted = term
        searchTask = Task { await load(0) }
    }

    @MainActor private func load(_ offset: Int) async {
        guard browsing else { return }
        await session.load(library.provider, query: search ? submitted : nil, at: offset)
    }
}

private struct RiskOverview: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    let items: [CVE]
    @Binding var selected: Severity?
    @Binding var tier: RiskTier?
    let busy: Bool
    let pending: Int
    let refreshed: Date?
    let failed: Bool
    let unread: Int

    private let bands: [Severity] = [.critical, .high, .medium, .low]
    private var loading: Bool { items.isEmpty && (busy || refreshed == nil) && !failed }
    private var p0: Int { items.filter { $0.riskTier == .p0 }.count }
    private var p1: Int { items.filter { $0.riskTier == .p1 }.count }
    private var kev: Int { items.filter { $0.kev == true }.count }

    var body: some View {
        let counts = Dictionary(grouping: items) { Severity($0.severity) }.mapValues(\.count)
        let columns = Array(repeating: GridItem(.flexible(), spacing: 8), count: typeSize.isAccessibilitySize ? 2 : 4)
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 10) {
                VStack(alignment: .leading, spacing: 5) {
                    Label("风险态势", systemImage: "waveform.path.ecg")
                        .font(.headline)
                        .accessibilityAddTraits(.isHeader)
                    status
                }
                Spacer(minLength: 0)
                ZStack {
                    Circle().fill(Color.white.opacity(0.13)).frame(width: 38, height: 38)
                    Image(systemName: "shield.lefthalf.filled")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(.white)
                }
                .accessibilityHidden(true)
            }

            LazyVGrid(columns: columns, spacing: 8) {
                Button { toggleTier(.p0) } label: {
                    heroTile("立即处置", value: loading ? "—" : "\(p0)", icon: RiskTier.p0.icon,
                             tint: Severity.critical.tint, selected: tier == .p0)
                }
                .buttonStyle(.plain)
                .disabled(items.isEmpty)
                .accessibilityAddTraits(tier == .p0 ? .isSelected : [])

                Button { toggleTier(.p1) } label: {
                    heroTile("重点关注", value: loading ? "—" : "\(p1)", icon: RiskTier.p1.icon,
                             tint: Severity.high.tint, selected: tier == .p1)
                }
                .buttonStyle(.plain)
                .disabled(items.isEmpty)
                .accessibilityAddTraits(tier == .p1 ? .isSelected : [])

                heroTile("KEV 收录", value: loading ? "—" : "\(kev)", icon: "bolt.fill",
                         tint: Color(red: 1, green: 0.43, blue: 0.53), selected: false)
                heroTile("未读通知", value: "\(unread)", icon: "bell.fill",
                         tint: Color(red: 0.45, green: 0.88, blue: 0.80), selected: false)
            }

            distribution(counts)

            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 6),
                                     count: typeSize.isAccessibilitySize ? 2 : 4), spacing: 6) {
                ForEach(bands) { band in
                    Button { toggle(band) } label: {
                        HStack(spacing: 5) {
                            Circle().fill(color(band)).frame(width: 7, height: 7)
                            Text(band.title).font(.caption.weight(.semibold))
                            Spacer(minLength: 0)
                            Text(loading || (failed && items.isEmpty) ? "—" : String(counts[band, default: 0]))
                                .font(.caption.weight(.bold).monospacedDigit())
                        }
                        .padding(.vertical, 7).padding(.horizontal, 8)
                        .background(Color.white.opacity(selected == band ? 0.26 : 0.08), in: Capsule())
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(items.isEmpty)
                    .accessibilityLabel("\(band.title)筛选")
                    .accessibilityValue(items.isEmpty ? "暂无数据" : "\(counts[band, default: 0]) 条")
                    .accessibilityAddTraits(selected == band ? .isSelected : [])
                }
            }

            if counts[.unknown] != nil || counts[Severity.none] != nil {
                HStack(spacing: 15) {
                    ForEach([Severity.unknown, Severity.none]) { band in
                        if let count = counts[band] {
                            Button { toggle(band) } label: {
                                Text("\(band.title) \(count) 条").underline(selected == band)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .font(.caption).foregroundStyle(Color.white.opacity(0.85))
            }
        }
        .padding(16)
        .foregroundStyle(.white)
        .background(
            LinearGradient(colors: [Color(red: 0.045, green: 0.13, blue: 0.18),
                                    Color(red: 0.02, green: 0.27, blue: 0.29)],
                           startPoint: .topLeading, endPoint: .bottomTrailing),
            in: RoundedRectangle(cornerRadius: 24, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 24, style: .continuous)
                .strokeBorder(Color.white.opacity(0.08), lineWidth: 1)
        )
        .shadow(color: Color.black.opacity(0.16), radius: 16, x: 0, y: 8)
    }

    private func heroTile(_ title: String, value: String, icon: String, tint: Color, selected: Bool) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 4) {
                Image(systemName: icon).font(.caption2.weight(.bold)).foregroundStyle(tint)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.white.opacity(0.82))
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
            }
            Text(value)
                .font(.system(.title2, design: .rounded, weight: .bold))
                .monospacedDigit()
                .foregroundStyle(.white)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(11)
        .background(Color.white.opacity(selected ? 0.24 : 0.10), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(selected ? tint : Color.clear, lineWidth: 1.5)
        )
        .accessibilityElement(children: .combine)
    }

    private var status: some View {
        HStack(spacing: 6) {
            if failed {
                Image(systemName: "exclamationmark.circle")
                Text("更新失败")
            } else if loading || busy {
                ProgressView().controlSize(.mini).tint(.white)
                Text(loading ? "正在连接" : (pending > 0 ? "核对中 · \(pending) 条" : "更新中"))
            } else if let refreshed {
                Text("\(items.count) 条 ·")
                Text(refreshed, style: .time)
                Text("更新")
            }
        }
        .font(.caption.monospacedDigit())
        .foregroundStyle(Color.white.opacity(0.86))
    }

    private func distribution(_ counts: [Severity: Int]) -> some View {
        GeometryReader { proxy in
            HStack(spacing: 0) {
                ForEach(Severity.allCases) { band in
                    if let count = counts[band] {
                        color(band)
                            .frame(width: proxy.size.width * CGFloat(count) / CGFloat(max(items.count, 1)))
                    }
                }
            }
        }
        .frame(height: 6)
        .background(Color.white.opacity(0.15))
        .clipShape(Capsule())
        .accessibilityHidden(true)
    }

    private func toggle(_ band: Severity) {
        selected = selected == band ? nil : band
    }

    private func toggleTier(_ value: RiskTier) {
        tier = tier == value ? nil : value
    }

    private func color(_ band: Severity) -> Color {
        switch band {
        case .critical: return Color(red: 1, green: 0.43, blue: 0.53)
        case .high: return Color(red: 1, green: 0.70, blue: 0.36)
        case .medium: return Color(red: 0.69, green: 0.64, blue: 1)
        case .low: return Color(red: 0.29, green: 0.86, blue: 0.72)
        case .none, .unknown: return Color.white.opacity(0.52)
        }
    }
}

private struct FeedPlaceholder: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Capsule().frame(width: 132, height: 12)
                Spacer()
                Capsule().frame(width: 64, height: 20)
            }
            Capsule().frame(height: 12)
            Capsule().frame(maxWidth: 208, maxHeight: 12)
            Capsule().frame(width: 76, height: 9)
        }
        .padding(.vertical, 10)
        .foregroundStyle(.quaternary)
        .accessibilityHidden(true)
    }
}
