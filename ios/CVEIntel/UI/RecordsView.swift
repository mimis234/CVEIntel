import SwiftUI

/// Local audit timeline: favorites, rule changes, notifications, risk escalations
/// and backup actions. Everything stays on device and is kept without a cap.
struct RecordsView: View {
    @Environment(Library.self) private var library
    @State private var group: ActivityGroup
    @State private var query = ""
    @State private var confirmClear = false

    init(initialGroup: ActivityGroup = .all) {
        _group = State(initialValue: initialGroup)
    }

    private var word: String { query.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var entries: [ActivityRecord] {
        let term = word
        return library.activity.filter { item in
            (group == .all || item.value.group == group)
                && (term.isEmpty || item.title.localizedCaseInsensitiveContains(term)
                    || item.detail.localizedCaseInsensitiveContains(term)
                    || item.cveId.localizedCaseInsensitiveContains(term)
                    || item.cna.localizedCaseInsensitiveContains(term))
        }
    }

    var body: some View {
        let items = entries
        let escalated = library.activity.filter { $0.value == .escalated }.count
        let collection = library.activity.filter { $0.value.group == .collection }.count
        let notices = library.activity.filter { $0.value == .notice }.count
        List {
            if !library.activity.isEmpty {
                HStack(spacing: 8) {
                    StatTile(value: "\(library.activity.count)", label: "全部", tint: .intel, icon: "clock.arrow.circlepath")
                    StatTile(value: "\(escalated)", label: "升级", tint: Severity.critical.tint, icon: "arrow.up.right")
                    StatTile(value: "\(collection)", label: "收藏", tint: Severity.high.tint, icon: "bookmark")
                    StatTile(value: "\(notices)", label: "通知", tint: Severity.medium.tint, icon: "bell")
                }
                .listRowInsets(EdgeInsets(top: 8, leading: 16, bottom: 4, trailing: 16))
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
            }
            Section {
                Picker("类型", selection: $group) {
                    ForEach(ActivityGroup.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets(top: 4, leading: 16, bottom: 4, trailing: 16))
            }

            if items.isEmpty {
                if library.activity.isEmpty {
                    ContentUnavailableView {
                        Label("暂无记录", systemImage: "clock.arrow.circlepath")
                    } description: {
                        Text("收藏、规则变更、通知、风险升级和备份操作都会记录在这里，仅保存在本机。")
                    }
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
                } else {
                    ContentUnavailableView {
                        Label("没有匹配的记录", systemImage: "line.3.horizontal.decrease.circle")
                    } description: {
                        Text("换个类型或关键词，或清除搜索条件。")
                    } actions: {
                        Button("清除筛选") {
                            query = ""
                            group = .all
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                    }
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
                }
            } else {
                Section {
                    ForEach(items, id: \.recordId) { item in
                        RecordRow(item: item)
                    }
                } header: {
                    Text("\(items.count) 条")
                } footer: {
                    Text("活动记录完整保留，不设条数上限；导出备份时会一并带走全部记录。")
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(Color.canvas)
        .navigationTitle("活动记录")
        .searchable(text: $query, prompt: "搜索标题、编号或 CNA")
        .toolbar {
            if !library.activity.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("清除", role: .destructive) { confirmClear = true }
                }
            }
        }
        .confirmationDialog("清除全部活动记录？", isPresented: $confirmClear, titleVisibility: .visible) {
            Button("清除记录", role: .destructive) { library.clearActivity() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("只清除活动记录，不影响收藏、标签、备注和通知历史。")
        }
    }
}

private struct RecordRow: View {
    let item: ActivityRecord

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .font(.caption.weight(.bold))
                .foregroundStyle(tint)
                .frame(width: 32, height: 32)
                .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(item.value.title)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(tint)
                    Spacer(minLength: 0)
                    Text(item.at.formatted(date: .abbreviated, time: .shortened))
                        .font(.caption2).foregroundStyle(.secondary)
                }
                Text(item.title).font(.subheadline.weight(.medium))
                if !item.detail.isEmpty {
                    Text(item.detail).font(.footnote).foregroundStyle(.secondary).lineLimit(3)
                }
            }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }

    private var icon: String {
        switch item.value {
        case .favorite: return "bookmark.fill"
        case .unfavorite: return "bookmark.slash"
        case .annotate: return "square.and.pencil"
        case .follow: return "plus.circle.fill"
        case .unfollow: return "minus.circle"
        case .rule: return "slider.horizontal.3"
        case .notice: return "bell.fill"
        case .escalated: return "arrow.up.right.circle.fill"
        case .export: return "square.and.arrow.up"
        case .importData: return "square.and.arrow.down"
        case .prune: return "trash"
        case .other: return "ellipsis.circle"
        }
    }

    private var tint: Color {
        switch item.value {
        case .escalated: return Severity.critical.tint
        case .favorite, .unfavorite, .annotate: return Severity.high.tint
        case .notice: return Color.intel
        case .follow, .unfollow, .rule: return Severity.medium.tint
        case .importData, .export: return RiskTier.p3.tint
        case .prune, .other: return .secondary
        }
    }
}

struct SearchHistoryView: View {
    @Environment(Library.self) private var library

    var body: some View {
        List {
            if library.searches.isEmpty {
                ContentUnavailableView {
                    Label("暂无搜索记录", systemImage: "clock.arrow.circlepath")
                } description: {
                    Text("在搜索页提交的关键词会保存在这里，方便再次查看。")
                }
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets())
            } else {
                Section {
                    ForEach(library.searches, id: \.key) { record in
                        NavigationLink {
                            FeedView(search: true, initialQuery: record.term)
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: "clock.arrow.circlepath")
                                    .foregroundStyle(Color.intel)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(record.term).font(.subheadline.weight(.medium))
                                    Text("\(record.count) 次 · \(record.at.formatted(date: .abbreviated, time: .shortened))")
                                        .font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                        .swipeActions(edge: .trailing) {
                            Button(role: .destructive) {
                                library.removeSearch(record)
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                        }
                    }
                } header: {
                    Text("\(library.searches.count) 条搜索记录")
                } footer: {
                    Text("搜索历史完整保留，不设条数上限；导出备份时会一并带走。")
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(Color.canvas)
        .navigationTitle("搜索历史")
        .toolbar {
            if !library.searches.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("清除", role: .destructive) { library.clearSearches() }
                }
            }
        }
    }
}
