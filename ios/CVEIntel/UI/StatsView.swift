import SwiftUI

/// Local analytics dashboard built only from data already stored on device.
struct StatsView: View {
    @Environment(Library.self) private var library
    @Environment(\.calendar) private var calendar
    @Environment(\.dynamicTypeSize) private var typeSize

    private var favorites: [CVE] {
        library.stored.values.filter { $0.favoriteAt != nil }.compactMap(\.value)
    }

    private var pool: [CVE] {
        let saved = favorites
        if !saved.isEmpty { return saved }
        return library.latest.pages.items
    }

    private var poolTitle: String { favorites.isEmpty ? "当前已加载情报" : "收藏漏洞" }

    private var totalRevisions: Int {
        library.revisions.values.reduce(0) { $0 + $1.count }
    }

    private var snapshotBytes: Int64 {
        library.stored.values.reduce(0) { $0 + Int64($1.snapshot.count) }
    }

    private var revisionBytes: Int64 {
        library.revisions.values.flatMap { $0 }.reduce(0) { $0 + Int64($1.snapshot.count) }
    }

    private var trend: [(Date, Int)] {
        let today = calendar.startOfDay(for: Date())
        return (0..<14).reversed().compactMap { offset -> (Date, Int)? in
            guard let day = calendar.date(byAdding: .day, value: -offset, to: today),
                  let next = calendar.date(byAdding: .day, value: 1, to: day) else { return nil }
            let count = library.history.values.filter { $0.receivedAt >= day && $0.receivedAt < next }.count
            return (day, count)
        }
    }

    private var topCNAs: [(String, Int)] {
        let counts = Dictionary(grouping: library.history.values, by: { $0.cna.isEmpty ? "未标注" : $0.cna })
            .mapValues(\.count)
        return counts.sorted {
            $0.value > $1.value || ($0.value == $1.value && $0.key < $1.key)
        }.prefix(6).map { ($0.key, $0.value) }
    }

    private var escalations: [ActivityRecord] {
        library.activity.filter { $0.value == .escalated }
    }

    private var kevCount: Int { pool.filter { $0.kev == true }.count }
    private var criticalCount: Int { pool.filter { ($0.cvss ?? 0) >= 9 }.count }

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                overviewCard
                riskCard
                trendCard
                topCNACard
                escalationCard
                storageCard
                Text("所有记录不设条数上限，仅受设备可用空间限制；数据全部保存在本机。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 8)
            }
            .padding(16)
        }
        .background(Color.canvas)
        .navigationTitle("统计看板")
        .navigationBarTitleDisplayMode(.inline)
    }

    private var overviewCard: some View {
        let columns = Array(repeating: GridItem(.flexible(), spacing: 8), count: typeSize.isAccessibilitySize ? 2 : 3)
        return VStack(alignment: .leading, spacing: 12) {
            cardTitle("本地概览", icon: "square.grid.2x2.fill")
            LazyVGrid(columns: columns, spacing: 8) {
                StatTile(value: "\(favorites.count)", label: "收藏", tint: .intel, icon: "bookmark.fill")
                StatTile(value: "\(library.history.count)", label: "通知", tint: Severity.high.tint, icon: "bell.fill")
                StatTile(value: "\(library.activity.count)", label: "活动记录", tint: Severity.medium.tint, icon: "clock.arrow.circlepath")
                StatTile(value: "\(totalRevisions)", label: "历史快照", tint: Severity.critical.tint, icon: "clock.arrow.2.circlepath")
                StatTile(value: "\(library.searches.count)", label: "搜索记录", tint: .intel, icon: "magnifyingglass")
                StatTile(value: "\(library.translations.count)", label: "译文缓存", tint: RiskTier.p3.tint, icon: "globe")
            }
        }
        .padding(16)
        .card()
    }

    private var riskCard: some View {
        let items = pool
        let total = max(items.count, 1)
        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                cardTitle("风险分布", icon: "waveform.path.ecg")
                Spacer()
                Text(poolTitle).font(.caption).foregroundStyle(.secondary)
            }
            ForEach(RiskTier.allCases, id: \.self) { tier in
                let count = items.filter { $0.riskTier == tier }.count
                HStack(spacing: 10) {
                    Text(tier.badge)
                        .font(.system(.caption, design: .rounded, weight: .bold))
                        .foregroundStyle(tier.tint)
                        .frame(width: 24, alignment: .leading)
                    VStack(alignment: .leading, spacing: 5) {
                        HStack {
                            Text(tier.title).font(.caption.weight(.semibold))
                            Spacer()
                            Text("\(count)").font(.caption.monospacedDigit().weight(.bold))
                        }
                        GeometryReader { proxy in
                            ZStack(alignment: .leading) {
                                Capsule().fill(Color.cardStroke.opacity(0.55))
                                Capsule()
                                    .fill(tier.tint)
                                    .frame(width: max(count > 0 ? 6 : 0,
                                                      proxy.size.width * CGFloat(count) / CGFloat(total)))
                            }
                        }
                        .frame(height: 6)
                    }
                }
                .accessibilityElement(children: .combine)
            }
            HStack(spacing: 8) {
                StatTile(value: "\(kevCount)", label: "KEV 收录", tint: Severity.critical.tint, icon: "bolt.fill")
                StatTile(value: "\(criticalCount)", label: "CVSS ≥ 9", tint: Severity.critical.tint, icon: "exclamationmark.octagon.fill")
                StatTile(value: averageScore(items), label: "平均 CVSS", tint: Severity.medium.tint, icon: "gauge")
            }
            .padding(.top, 2)
            if items.isEmpty {
                Text("暂无已加载的漏洞数据。刷新首页或收藏漏洞后，这里会显示分布。")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(16)
        .card()
    }

    private var trendCard: some View {
        let values = trend
        let maxValue = max(values.map { $0.1 }.max() ?? 0, 1)
        let total = values.reduce(0) { $0 + $1.1 }
        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                cardTitle("近 14 天通知", icon: "chart.bar.fill")
                Spacer()
                Text("共 \(total) 条").font(.caption).foregroundStyle(.secondary)
            }
            GeometryReader { proxy in
                let barArea = max(proxy.size.height - 18, 12)
                HStack(alignment: .bottom, spacing: 4) {
                    ForEach(values.indices, id: \.self) { index in
                        let value = values[index].1
                        VStack(spacing: 4) {
                            RoundedRectangle(cornerRadius: 3, style: .continuous)
                                .fill(value > 0 ? Color.intel : Color.cardStroke.opacity(0.55))
                                .frame(height: max(3, barArea * CGFloat(value) / CGFloat(maxValue)))
                            Text(index % 3 == 0 ? dayLabel(values[index].0) : " ")
                                .font(.system(size: 9))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .minimumScaleFactor(0.6)
                        }
                        .frame(maxWidth: .infinity)
                    }
                }
                .frame(height: proxy.size.height, alignment: .bottom)
            }
            .frame(height: 110)
            if total == 0 {
                Text("还没有通知记录。开启远程通知后，收到的提醒会按天统计在这里。")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(16)
        .card()
    }

    private var topCNACard: some View {
        let rows = topCNAs
        let maxValue = max(rows.map { $0.1 }.max() ?? 0, 1)
        return VStack(alignment: .leading, spacing: 12) {
            cardTitle("通知来源 CNA", icon: "building.2.fill")
            if rows.isEmpty {
                Text("暂无通知来源数据。").font(.caption).foregroundStyle(.secondary)
            } else {
                ForEach(rows.indices, id: \.self) { index in
                    let row = rows[index]
                    HStack(spacing: 10) {
                        Text(row.0)
                            .font(.caption.weight(.semibold))
                            .lineLimit(1)
                            .frame(width: 86, alignment: .leading)
                        GeometryReader { proxy in
                            ZStack(alignment: .leading) {
                                Capsule().fill(Color.cardStroke.opacity(0.55))
                                Capsule().fill(Color.intel)
                                    .frame(width: max(6, proxy.size.width * CGFloat(row.1) / CGFloat(maxValue)))
                            }
                        }
                        .frame(height: 6)
                        Text("\(row.1)")
                            .font(.caption.monospacedDigit().weight(.bold))
                            .frame(width: 26, alignment: .trailing)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
        }
        .padding(16)
        .card()
    }

    private var escalationCard: some View {
        let list = escalations
        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                cardTitle("风险升级", icon: "arrow.up.right.circle.fill")
                Spacer()
                Text("\(list.count) 条").font(.caption).foregroundStyle(.secondary)
            }
            if list.isEmpty {
                Text("收藏或缓存过的漏洞出现 CVSS 上调、新增 KEV 或 EPSS 跃升时，会在这里和活动记录中列出。")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                ForEach(Array(list.prefix(5)), id: \.recordId) { item in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(item.title).font(.subheadline.weight(.semibold)).lineLimit(2)
                            Spacer(minLength: 6)
                            Text(item.at, format: .dateTime.month().day().hour().minute())
                                .font(.caption2).foregroundStyle(.secondary)
                        }
                        if !item.detail.isEmpty {
                            Text(item.detail).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                        }
                    }
                    .padding(.vertical, 2)
                    if item.recordId != list.prefix(5).last?.recordId { Divider() }
                }
                if list.count > 5 {
                    NavigationLink {
                        RecordsView(initialGroup: .risk)
                    } label: {
                        Label("查看全部风险升级记录", systemImage: "chevron.forward.circle")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Color.intel)
                    }
                }
            }
        }
        .padding(16)
        .card()
    }

    private var storageCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            cardTitle("本机数据", icon: "internaldrive.fill")
            row("详情快照", value: "\(library.stored.count) 条 · \(bytes(snapshotBytes))")
            Divider()
            row("历史快照", value: "\(totalRevisions) 版 · \(bytes(revisionBytes))")
            Divider()
            row("活动记录", value: "\(library.activity.count) 条")
            Divider()
            row("通知历史", value: "\(library.history.count) 条")
            Divider()
            row("搜索记录", value: "\(library.searches.count) 条")
            Divider()
            row("译文缓存", value: "\(library.translations.count) 条")
        }
        .padding(16)
        .card()
    }

    private func cardTitle(_ title: String, icon: String) -> some View {
        Label(title, systemImage: icon)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(Color.intel)
            .accessibilityAddTraits(.isHeader)
    }

    private func row(_ title: String, value: String) -> some View {
        HStack {
            Text(title).font(.subheadline).foregroundStyle(.secondary)
            Spacer()
            Text(value).font(.subheadline.monospacedDigit().weight(.medium))
        }
        .accessibilityElement(children: .combine)
    }

    private func averageScore(_ items: [CVE]) -> String {
        let scores = items.compactMap(\.cvss)
        guard !scores.isEmpty else { return "—" }
        let average = scores.reduce(0, +) / Double(scores.count)
        return average.formatted(.number.precision(.fractionLength(1)))
    }

    private func dayLabel(_ date: Date) -> String {
        "\(calendar.component(.month, from: date))/\(calendar.component(.day, from: date))"
    }

    private func bytes(_ value: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: value, countStyle: .file)
    }
}
