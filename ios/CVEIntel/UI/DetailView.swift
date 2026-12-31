import SwiftUI

struct DetailView: View {
    @Environment(Library.self) private var library
    let id: String
    var seed: CVE? = nil
    var preview: CVE? = nil
    var fromNotification = false
    @State private var live: CVE?
    @State private var retained: CVE?
    @State private var snapshotDate: Date?
    @State private var loading = false
    @State private var failure: String?
    @State private var copied = false
    @State private var withdrewDuringSession = false
    private var withdrawn: Bool { withdrewDuringSession || library.stored[id]?.withdrawn == true }

    private var item: CVE? { live ?? library.stored[id]?.value ?? retained ?? seed }

    var body: some View {
        List {
            if withdrawn {
                Label {
                    Text("发布方已撤回此 CVE。下方资料仅供回顾。")
                        .font(.subheadline.weight(.medium))
                } icon: {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
            } else if let failure {
                RetryRow(message: failure) { Task { await reload() } }
            }
            if let item {
                heading(item)
                metrics(item)
                DescriptionSection(id: id, summary: item.summary)
                if !library.snapshotRevisions(for: id).isEmpty { revisions(item) }
                classifications(item)
                if library.isFavorite(id) {
                    Section {
                        NavigationLink { NotesView(id: id) } label: {
                            Label {
                                Text("标签和备注").font(.headline)
                            } icon: {
                                Image(systemName: "square.and.pencil").foregroundStyle(Color.intel)
                            }
                        }
                        if let record = library.stored[id] {
                            if !record.tags.isEmpty {
                                TagPills(tags: record.tags.tagList)
                            }
                            if !record.note.isEmpty { Text(record.note).lineSpacing(4).textSelection(.enabled) }
                        }
                    }
                }
                links(item)
            } else if let preview, !withdrawn {
                Section("索引摘要 · 待核对") {
                    SeverityBadge(severity: Severity(preview.severity), score: preview.cvss == nil ? nil : preview.scoreText)
                    if !preview.title.isEmpty { Text(preview.title).font(.headline) }
                    if let product = preview.products.first { Text(product).foregroundStyle(.secondary) }
                }
            } else if let note = library.history[id] {
                Section("通知摘要") {
                    SeverityBadge(severity: Severity(note.severity))
                    Text(note.cna).font(.headline)
                    Text(note.summary)
                }
            }
            if loading && item == nil {
                ProgressView("正在获取详情")
                    .frame(maxWidth: .infinity).padding(.vertical, 32)
                    .listRowBackground(Color.clear)
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(Color.canvas)
        .listSectionSpacing(16)
        .navigationTitle(id)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    UIPasteboard.general.string = id
                    copied = true
                } label: {
                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                        .contentTransition(.symbolEffect(.replace))
                        .accessibilityLabel(copied ? "已复制" : "复制 CVE 编号")
                }
                if let item {
                    ShareLink(item: shareText(item), subject: Text(item.id)) {
                        Image(systemName: "square.and.arrow.up")
                            .accessibilityLabel("分享漏洞摘要")
                    }
                    let favorite = library.isFavorite(id)
                    Button {
                        if live == nil {
                            retained = item
                            snapshotDate = library.stored[id]?.savedAt
                        }
                        library.toggleFavorite(item)
                    } label: {
                        Image(systemName: favorite ? "bookmark.fill" : "bookmark")
                            .contentTransition(.symbolEffect(.replace))
                            .accessibilityLabel(favorite ? "取消收藏" : "收藏")
                    }
                    .disabled(withdrawn && !favorite)
                }
            }
        }
        .task(id: id) {
            library.markRead(id)
            if fromNotification {
                library.retainNotificationDetail(id)
                // Dismissing the sheet should not cancel a requested offline copy.
                if live == nil { Task { await reload() } }
            } else if live == nil {
                await reload()
            }
        }
        .refreshable { await reload(refresh: true) }
    }

    private func heading(_ item: CVE) -> some View {
        let tier = item.riskTier
        return Section {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    HeroTag(text: "\(tier.badge) \(tier.title)", icon: tier.icon)
                    HeroTag(text: Severity(item.severity).title, icon: "gauge")
                    if item.kev == true { HeroTag(text: "KEV", icon: "bolt.fill") }
                    Spacer(minLength: 0)
                    if library.isFavorite(id) {
                        Image(systemName: "bookmark.fill")
                            .foregroundStyle(.white)
                            .accessibilityLabel("已收藏")
                    }
                }
                // A record without a formal title may use the opening of its description.
                if !item.title.isEmpty && !item.summary.hasPrefix(item.title) {
                    headline(item.title)
                } else if let product = item.products.first {
                    headline(product)
                } else if !item.title.isEmpty {
                    headline(item.title + (item.title.count < item.summary.count ? "…" : ""))
                }
                if item.published != nil || item.updated != nil {
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 16) { dates(item) }.fixedSize(horizontal: true, vertical: false)
                        VStack(alignment: .leading, spacing: 4) { dates(item) }
                    }
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(Color.white.opacity(0.74))
                }
                if live == nil, let date = library.stored[id]?.savedAt ?? snapshotDate {
                    Label("离线快照 · \(date.formatted(date: .abbreviated, time: .shortened))", systemImage: "internaldrive")
                        .font(.footnote.weight(.medium))
                        .foregroundStyle(Color.white.opacity(0.82))
                }
                Rectangle().fill(Color.white.opacity(0.16)).frame(height: 1)
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 12) {
                        issuer(item).fixedSize(horizontal: true, vertical: false)
                        Spacer(minLength: 0)
                        if !item.cna.isEmpty { followAction(item.cna) }
                    }
                    VStack(alignment: .leading, spacing: 10) {
                        issuer(item)
                        if !item.cna.isEmpty { followAction(item.cna) }
                    }
                }
            }
            .padding(18)
            .foregroundStyle(.white)
            .background(tier.heroGradient, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 24, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.08), lineWidth: 1)
            )
            .listRowInsets(EdgeInsets(top: 8, leading: 16, bottom: 6, trailing: 16))
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
        }
    }

    private func followAction(_ cna: String) -> some View {
        let following = library.follows[cna] != nil
        return Button {
            library.toggleFollow(cna)
        } label: {
            Label(following ? "已关注" : "关注", systemImage: following ? "checkmark" : "plus")
                .font(.caption.weight(.bold))
                .foregroundStyle(.white)
                .padding(.vertical, 7).padding(.horizontal, 13)
                .background(Color.white.opacity(following ? 0.10 : 0.20), in: Capsule())
                .fixedSize()
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(following ? "取消关注" : "关注") \(cna)")
    }

    private func headline(_ title: String) -> some View {
        Text(title)
            .font(.title3.weight(.bold))
            .lineSpacing(3)
            .foregroundStyle(.white)
            .accessibilityAddTraits(.isHeader)
            .textSelection(.enabled)
    }

    @ViewBuilder private func dates(_ item: CVE) -> some View {
        if let published = item.published {
            Label("发布 \(published.formatted(date: .numeric, time: .omitted))", systemImage: "calendar")
        }
        if let updated = item.updated {
            Label("更新 \(updated.formatted(date: .numeric, time: .shortened))", systemImage: "clock.arrow.circlepath")
        }
    }

    private func issuer(_ item: CVE) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "building.2.fill")
                .font(.title3)
                .foregroundStyle(.white)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text("发布机构 · CNA").font(.caption).foregroundStyle(Color.white.opacity(0.68))
                Text(item.cna.isEmpty ? "暂未提供" : item.cna)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func metrics(_ item: CVE) -> some View {
        let factors = Risk.priorityFactors(cvss: item.cvss, kev: item.kev, epss: item.epss,
                                           followed: library.follows[item.cna] != nil,
                                           published: item.published)
        return Section {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 6) {
                    Text("风险指标").font(.headline).accessibilityAddTraits(.isHeader)
                    Spacer(minLength: 0)
                    RiskBadge(tier: item.riskTier)
                    SeverityBadge(severity: Severity(item.severity))
                }
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 20) {
                        scoreDial(item)
                        VStack(alignment: .leading, spacing: 10) {
                            exposure(item)
                            Divider()
                            probability(item)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    VStack(alignment: .leading, spacing: 12) {
                        signal("CVSS", value: item.cvss == nil ? "暂无评分" : item.scoreText)
                        exposure(item)
                        probability(item)
                    }
                }
                if !factors.isEmpty {
                    Label("排序依据：" + factors.joined(separator: " · "), systemImage: "arrow.up.arrow.down")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 6)
            DisclosureGroup("指标说明与评分明细") {
                Text("KEV 表示 CISA 已知遭利用漏洞目录的收录状态。EPSS 估计未来 30 天内漏洞被实际利用的概率。")
                    .font(.footnote).lineSpacing(3).foregroundStyle(.secondary)
                if !item.ratings.isEmpty {
                    ForEach(item.ratings, id: \.self) { rating in
                        Text(rating).font(.caption.monospaced()).textSelection(.enabled)
                    }
                } else if let vector = item.vector {
                    Text(vector).font(.caption.monospaced()).textSelection(.enabled)
                }
            }
            .font(.subheadline)
        }
    }

    private func scoreDial(_ item: CVE) -> some View {
        let tint = Severity(item.severity).tint
        return VStack(spacing: 0) {
            Text(item.scoreText).font(.system(.largeTitle, design: .rounded, weight: .bold))
                .monospacedDigit()
            Text("CVSS").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
        }
        .padding(20)
        .frame(minWidth: 110, minHeight: 110)
        .fixedSize()
        .background {
            ZStack {
                if let score = item.cvss {
                    Circle().trim(from: 0, to: 0.75)
                        .stroke(Color.secondary.opacity(0.16), style: StrokeStyle(lineWidth: 9, lineCap: .round))
                    if score > 0 {
                        Circle().trim(from: 0, to: 0.75 * CGFloat(min(score, 10)) / 10)
                            .stroke(tint, style: StrokeStyle(lineWidth: 9, lineCap: .round))
                    }
                } else {
                    Circle().trim(from: 0, to: 0.75)
                        .stroke(Color.secondary.opacity(0.4), style: StrokeStyle(lineWidth: 5, lineCap: .round, dash: [2, 9]))
                }
            }
            .padding(5)
            .rotationEffect(.degrees(135))
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("CVSS")
        .accessibilityValue(item.cvss == nil ? "暂无评分" : "\(item.scoreText) 分，满分 10 分")
    }

    private func exposure(_ item: CVE) -> some View {
        signal("CISA KEV", value: item.kev.map { $0 ? "已收录" : "未收录" } ?? (loading ? "查询中" : "暂无数据"),
               highlight: item.kev == true)
    }

    private func probability(_ item: CVE) -> some View {
        signal("EPSS · 30 天", value: item.epss == nil ? (loading ? "查询中" : "暂无数据") : item.probabilityText)
    }

    private func signal(_ title: String, value: String, highlight: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption.weight(.medium)).foregroundStyle(.secondary)
            HStack(spacing: 4) {
                if highlight { Image(systemName: "bolt.fill").foregroundStyle(.red) }
                Text(value).font(.headline.monospacedDigit())
            }
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private func classifications(_ item: CVE) -> some View {
        if !item.products.isEmpty || !item.cwes.isEmpty || !item.cpes.isEmpty {
            Section("影响范围与分类") {
                if !item.cwes.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(item.cwes, id: \.self) { cwe in
                                Text(cwe)
                                    .font(.caption.weight(.semibold).monospaced())
                                    .foregroundStyle(Color.intel)
                                    .padding(.vertical, 4).padding(.horizontal, 8)
                                    .background(Color.intel.opacity(0.1), in: Capsule())
                            }
                        }
                    }
                }
                ForEach(item.products, id: \.self) { name in
                    Label(name, systemImage: "shippingbox")
                        .font(.subheadline)
                        .labelStyle(.titleAndIcon)
                }
                if !item.cpes.isEmpty {
                    DisclosureGroup("CPE（\(item.cpes.count)）") {
                        ForEach(item.cpes, id: \.self) { cpe in
                            Text(cpe).font(.caption.monospaced()).textSelection(.enabled)
                        }
                    }
                }
            }
        }
        if !item.solutions.isEmpty {
            Section("发布方修复建议") {
                ForEach(item.solutions, id: \.self) { advice in Text(advice).textSelection(.enabled) }
            }
        }
    }

    private func revisions(_ item: CVE) -> some View {
        let list = library.snapshotRevisions(for: id)
        return Section {
            ForEach(list.indices, id: \.self) { index in
                let revision = list[index]
                let risky = revision.changed.contains("KEV") || revision.changed.contains("CVSS")
                HStack(alignment: .top, spacing: 12) {
                    VStack(spacing: 0) {
                        Circle()
                            .fill(risky ? Severity.critical.tint : Color.intel)
                            .frame(width: 9, height: 9)
                            .padding(.top, 5)
                        if index < list.count - 1 {
                            Rectangle()
                                .fill(Color.cardStroke)
                                .frame(width: 2, height: 42)
                        }
                    }
                    .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            Text(revision.capturedAt.formatted(date: .abbreviated, time: .shortened))
                                .font(.caption).foregroundStyle(.secondary)
                            Spacer(minLength: 0)
                            if risky {
                                Label("风险变化", systemImage: "arrow.up.right.circle.fill")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(Severity.critical.tint)
                            }
                        }
                        Text(revision.changed).font(.subheadline)
                        if let revised = revision.revision {
                            Text("发布方修订 \(revised.formatted(date: .abbreviated, time: .shortened))")
                                .font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(.vertical, 4)
            }
        } header: {
            Text("更新记录 · \(list.count) 个历史版本")
        } footer: {
            Text("完整保留每次修订的快照，用于对比发布方修订；风险升级会同时记入活动记录。")
        }
    }

    private func links(_ item: CVE) -> some View {
        Section {
            if let url = URL(string: "https://www.cve.org/CVERecord?id=\(id)") {
                reference(url, official: true)
            }
            ForEach(item.references, id: \.self) { url in
                reference(url)
            }
        } header: {
            Text("参考资料")
        } footer: {
            Text("长按可复制链接。打开外部网站前，请核对域名和发布方。")
        }
    }

    private func reference(_ url: URL, official: Bool = false) -> some View {
        Link(destination: url) {
            HStack(spacing: 12) {
                Image(systemName: official ? "checkmark.seal.fill" : "link")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.intel)
                    .frame(width: 32, height: 32)
                    .background(Color.intel.opacity(0.1), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(official ? "CVE 官方记录" : (url.host ?? "外部链接"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(official ? Color.intel : Color.primary)
                    Text(url.absoluteString)
                        .font(.caption).foregroundStyle(.secondary)
                        .lineLimit(2).truncationMode(.middle)
                }
                Spacer(minLength: 0)
                Image(systemName: "arrow.up.right").font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.intel)
                    .accessibilityHidden(true)
            }
            .padding(.vertical, 4)
            .contentShape(Rectangle())
        }
        .contextMenu {
            Button {
                UIPasteboard.general.string = url.absoluteString
            } label: {
                Label("复制链接", systemImage: "doc.on.doc")
            }
        }
    }

    private func shareText(_ item: CVE) -> String {
        var lines = ["\(item.id) · \(item.riskTier.badge) \(item.riskTier.title) · \(Severity(item.severity).title)"]
        if let cvss = item.cvss { lines.append("CVSS \(item.scoreText)") }
        if item.kev == true { lines.append("CISA KEV 已收录") }
        if item.epss != nil { lines.append("EPSS \(item.probabilityText)") }
        if !item.title.isEmpty { lines.append(item.title) }
        lines.append("https://www.cve.org/CVERecord?id=\(item.id)")
        return lines.joined(separator: "\n")
    }

    @MainActor private func reload(refresh: Bool = false) async {
        guard !loading else { return }
        loading = true
        failure = nil
        defer { loading = false }
        do {
            let previous = item
            var fresh = try await library.provider.detail(id, refresh: refresh || fromNotification) { record in
                guard !Task.isCancelled, previous == nil else { return }
                live = record
            }
            guard !Task.isCancelled else { return }
            if let previous { fresh.preserveSupplement(from: previous) }
            withdrewDuringSession = false
            live = fresh
            library.cache(fresh, fromNotification: fromNotification)
        } catch IntelError.withdrawn {
            withdrewDuringSession = true
            library.markWithdrawn(id)
        } catch {
            if !Task.isCancelled { failure = "未能更新。\(error.localizedDescription)" }
        }
    }
}

private struct NotesView: View {
    @Environment(Library.self) private var library
    @Environment(\.dismiss) private var dismiss
    let id: String
    @State private var tags = ""
    @State private var note = ""

    var body: some View {
        Form {
            Section("标签") {
                TextField("多个标签用逗号分隔", text: $tags, axis: .vertical)
                    .lineLimit(1...4)
                if !tags.tagList.isEmpty {
                    TagPills(tags: tags.tagList)
                }
            }
            Section {
                TextEditor(text: $note).lineSpacing(4).frame(minHeight: 160)
            } header: {
                Text("备注")
            } footer: {
                Text("内容仅保存在本机，取消收藏时一并删除。")
            }
        }
        .scrollDismissesKeyboard(.interactively)
        .navigationTitle("标签和备注")
        .onAppear {
            tags = library.stored[id]?.tags ?? ""
            note = library.stored[id]?.note ?? ""
        }
        .toolbar {
            Button("保存") {
                library.annotate(id: id, tags: tags, note: note)
                if library.failure == nil { dismiss() }
            }
        }
    }
}
