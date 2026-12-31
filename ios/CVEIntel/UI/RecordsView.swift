import SwiftUI

/// Local audit timeline: favorites, rule changes, notifications, risk escalations
/// and backup actions. Everything stays on device.
struct RecordsView: View {
    @Environment(Library.self) private var library
    @State private var group: ActivityGroup = .all
    @State private var confirmClear = false

    private var entries: [ActivityRecord] {
        let list = library.activity
        guard group != .all else { return list }
        return list.filter { $0.value.group == group }
    }

    var body: some View {
        let items = entries
        List {
            Section {
                Picker("类型", selection: $group) {
                    ForEach(ActivityGroup.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets())
            }

            if items.isEmpty {
                ContentUnavailableView {
                    Label("暂无记录", systemImage: "clock.arrow.circlepath")
                } description: {
                    Text("收藏、规则变更、通知、风险升级和备份操作都会记录在这里，仅保存在本机。")
                }
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets())
            } else {
                Section {
                    ForEach(items, id: \.recordId) { item in
                        RecordRow(item: item)
                    }
                } header: {
                    Text("\(items.count) 条")
                } footer: {
                    Text("最多保留最近 3000 条活动记录；导出备份时会一并带走最近 500 条。")
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("活动记录")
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
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(item.value.title)
                    .font(.caption.weight(.bold))
                    .foregroundStyle(tint)
                    .padding(.vertical, 3).padding(.horizontal, 7)
                    .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                Spacer(minLength: 0)
                Text(item.at.formatted(date: .abbreviated, time: .shortened))
                    .font(.caption2).foregroundStyle(.secondary)
            }
            Text(item.title).font(.subheadline.weight(.medium))
            if !item.detail.isEmpty {
                Text(item.detail).font(.footnote).foregroundStyle(.secondary).lineLimit(3)
            }
        }
        .padding(.vertical, 4)
    }

    private var tint: Color {
        switch item.value {
        case .escalated: return Severity.critical.tint
        case .notice: return Color.intel
        default: return .secondary
        }
    }
}
