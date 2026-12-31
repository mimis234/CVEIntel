import SwiftUI

extension Color {
    static func ink(light: UInt32, dark: UInt32) -> Color {
        Color(uiColor: UIColor { traits in
            let rgb = traits.userInterfaceStyle == .dark ? dark : light
            return UIColor(red: CGFloat(rgb >> 16) / 255, green: CGFloat(rgb >> 8 & 255) / 255,
                           blue: CGFloat(rgb & 255) / 255, alpha: 1)
        })
    }

    static let intel = Color.ink(light: 0x006963, dark: 0x50DAC4)
    /// Page background behind lists and cards.
    static let canvas = Color.ink(light: 0xF2F4F7, dark: 0x090D12)
    static let card = Color.ink(light: 0xFFFFFF, dark: 0x141A22)
    static let cardStroke = Color.ink(light: 0xE2E7EE, dark: 0x252F3B)
}

extension Severity {
    var tint: Color {
        switch self {
        case .critical: return .ink(light: 0xB61D42, dark: 0xFF8EA2)
        case .high: return .ink(light: 0xA6450B, dark: 0xFFB36F)
        case .medium: return .ink(light: 0x5242B1, dark: 0xB8AEFF)
        case .low: return .intel
        case .none, .unknown: return .ink(light: 0x515F70, dark: 0xC4CCDA)
        }
    }
}

extension RiskTier {
    var tint: Color {
        switch self {
        case .p0: return Severity.critical.tint
        case .p1: return Severity.high.tint
        case .p2: return Severity.medium.tint
        case .p3: return Severity.low.tint
        }
    }

    var icon: String {
        switch self {
        case .p0: return "exclamationmark.octagon.fill"
        case .p1: return "exclamationmark.triangle.fill"
        case .p2: return "circle.lefthalf.filled"
        case .p3: return "checkmark.circle"
        }
    }

    /// Dark gradient used for hero headers. Kept dark in both appearances so
    /// white text stays readable.
    var heroGradient: LinearGradient {
        switch self {
        case .p0:
            return LinearGradient(colors: [Color(red: 0.30, green: 0.04, blue: 0.12),
                                           Color(red: 0.58, green: 0.09, blue: 0.21)],
                                  startPoint: .topLeading, endPoint: .bottomTrailing)
        case .p1:
            return LinearGradient(colors: [Color(red: 0.25, green: 0.11, blue: 0.03),
                                           Color(red: 0.50, green: 0.25, blue: 0.06)],
                                  startPoint: .topLeading, endPoint: .bottomTrailing)
        case .p2:
            return LinearGradient(colors: [Color(red: 0.11, green: 0.09, blue: 0.28),
                                           Color(red: 0.25, green: 0.20, blue: 0.52)],
                                  startPoint: .topLeading, endPoint: .bottomTrailing)
        case .p3:
            return LinearGradient(colors: [Color(red: 0.03, green: 0.16, blue: 0.20),
                                           Color(red: 0.04, green: 0.32, blue: 0.30)],
                                  startPoint: .topLeading, endPoint: .bottomTrailing)
        }
    }
}

extension CVE {
    var scoreText: String { cvss?.formatted(.number.precision(.fractionLength(1))) ?? "—" }
    var probabilityText: String {
        guard let epss else { return "—" }
        if epss > 0, epss < 0.0001 { return "<0.01%" }
        return epss.formatted(.percent.precision(.fractionLength(0...2)))
    }
}

extension String {
    /// Splits the free-form tags field on common separators.
    var tagList: [String] {
        split(whereSeparator: { ",，;；\n".contains($0) })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }
}

struct CardBackground: ViewModifier {
    var radius: CGFloat = 20

    func body(content: Content) -> some View {
        content
            .background(Color.card, in: RoundedRectangle(cornerRadius: radius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .strokeBorder(Color.cardStroke, lineWidth: 0.8)
            )
    }
}

extension View {
    func card(radius: CGFloat = 20) -> some View {
        modifier(CardBackground(radius: radius))
    }
}

struct SeverityBadge: View {
    let severity: Severity
    var score: String? = nil

    var body: some View {
        HStack(spacing: 4) {
            Text(severity.title)
            if let score { Text(score).monospacedDigit() }
        }
        .font(.system(.caption, design: .rounded, weight: .bold))
        .foregroundStyle(severity.tint)
        .padding(.vertical, 4).padding(.horizontal, 8)
        .background(severity.tint.opacity(0.11), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .fixedSize()
        .accessibilityElement(children: .combine)
    }
}

struct RiskBadge: View {
    let tier: RiskTier

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: tier.icon).font(.system(size: 9, weight: .bold))
            Text("\(tier.badge) \(tier.title)")
        }
        .font(.system(.caption2, design: .rounded, weight: .bold))
        .foregroundStyle(tier.tint)
        .padding(.vertical, 4).padding(.horizontal, 7)
        .background(tier.tint.opacity(0.13), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
        .fixedSize()
        .accessibilityElement(children: .combine)
        .accessibilityLabel("处置优先级 \(tier.badge) \(tier.title)")
    }
}

/// Translucent tag used on dark gradient hero cards.
struct HeroTag: View {
    let text: String
    var icon: String? = nil

    var body: some View {
        HStack(spacing: 4) {
            if let icon { Image(systemName: icon).font(.system(size: 10, weight: .bold)) }
            Text(text)
        }
        .font(.system(.caption, design: .rounded, weight: .bold))
        .foregroundStyle(.white)
        .padding(.vertical, 5).padding(.horizontal, 9)
        .background(Color.white.opacity(0.16), in: Capsule())
        .fixedSize()
    }
}

struct FilterChip: View {
    let title: String
    var icon: String? = nil
    let selected: Bool
    var tint: Color = .intel
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 5) {
                if let icon { Image(systemName: icon).font(.caption.weight(.semibold)) }
                Text(title)
            }
            .font(.subheadline.weight(.semibold))
            .padding(.horizontal, 13).padding(.vertical, 8)
            .foregroundStyle(selected ? Color.white : Color.primary)
            .background(selected ? tint : Color.card, in: Capsule())
            .overlay(Capsule().strokeBorder(selected ? Color.clear : Color.cardStroke, lineWidth: 0.8))
            .frame(minHeight: 44)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

struct StatTile: View {
    let value: String
    let label: String
    let tint: Color
    var icon: String? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 5) {
                if let icon {
                    Image(systemName: icon)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(tint)
                }
                Text(label)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Text(value)
                .font(.system(.title2, design: .rounded, weight: .bold))
                .monospacedDigit()
                .foregroundStyle(.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(tint.opacity(0.09), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

struct TagPills: View {
    let tags: [String]
    var tint: Color = .intel

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(tags, id: \.self) { tag in
                    Text(tag)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(tint)
                        .padding(.vertical, 4).padding(.horizontal, 8)
                        .background(tint.opacity(0.11), in: Capsule())
                }
            }
        }
    }
}

struct CVERow: View {
    @Environment(Library.self) private var library
    let item: CVE
    var metadata: String = ""
    var provisional = false

    var body: some View {
        let isRead = library.read.contains(item.id)
        let tier = item.riskTier
        VStack(alignment: .leading, spacing: 8) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) { number(isRead: isRead).fixedSize(); Spacer(minLength: 0); badge }
                VStack(alignment: .leading, spacing: 6) { number(isRead: isRead); badge }
            }
            if library.stored[item.id]?.withdrawn == true {
                Label("已撤回 · 历史快照", systemImage: "exclamationmark.triangle")
                    .font(.caption).foregroundStyle(.orange)
            }
            Text([item.title, item.summary, item.products.first ?? ""].first { !$0.isEmpty } ?? "待补充描述")
                .font(.subheadline)
                .foregroundStyle(isRead ? Color.secondary : .primary)
                .lineSpacing(2)
                .lineLimit(3)
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 8) { source.fixedSize(); Spacer(minLength: 0); signals.fixedSize() }
                VStack(alignment: .leading, spacing: 4) { source; signals }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            if !metadata.isEmpty {
                Label(metadata, systemImage: "tag")
                    .font(.caption).lineLimit(2).foregroundStyle(Color.intel)
            }
        }
        .padding(.vertical, 9)
        .padding(.leading, 12)
        .background(alignment: .leading) {
            Capsule()
                .fill(tier.tint.opacity(tier.focused ? 0.85 : 0.22))
                .frame(width: 3.5)
        }
        .accessibilityElement(children: .combine)
    }

    private func number(isRead: Bool) -> some View {
        HStack(spacing: 6) {
            Circle().fill(isRead ? Color.clear : Color.intel).frame(width: 6, height: 6)
                .accessibilityLabel(isRead ? "已读" : "未读")
            Text(item.id).font(.system(.subheadline, design: .monospaced, weight: .bold))
                .foregroundStyle(isRead ? Color.secondary : .primary)
            if library.isFavorite(item.id) {
                Image(systemName: "bookmark.fill").font(.caption2).foregroundStyle(Color.intel)
                    .accessibilityLabel("已收藏")
            }
        }
    }

    private var badge: some View {
        HStack(spacing: 6) {
            if item.riskTier.focused { RiskBadge(tier: item.riskTier) }
            SeverityBadge(severity: Severity(item.severity), score: item.cvss == nil ? nil : item.scoreText)
        }
    }

    private var source: some View {
        HStack(spacing: 6) {
            if provisional {
                Label("待核对", systemImage: "clock").foregroundStyle(Color.intel)
            } else {
                Text(item.cna.isEmpty ? "未标注 CNA" : item.cna).fontWeight(.medium).lineLimit(1)
            }
            if let date = item.published {
                Text("·")
                if Calendar.current.isDateInToday(date) {
                    Text(date, style: .time)
                } else {
                    Text(date, format: .dateTime.month().day())
                }
            }
        }
    }

    private var signals: some View {
        HStack(spacing: 8) {
            if item.kev == true {
                Label("KEV", systemImage: "bolt.fill").foregroundStyle(Severity.critical.tint).fontWeight(.semibold)
            }
            if item.epss != nil {
                Text("EPSS \(item.probabilityText)").monospacedDigit()
            } else if let cwe = item.cwes.first {
                Text(cwe).monospacedDigit()
            }
        }
    }
}

// Value navigation keeps the detail open when a filter removes its source
// row, for example after marking an unread item as read.
struct CVEDestination: Hashable {
    let item: CVE
    let provisional: Bool

    @MainActor var detail: some View {
        DetailView(id: item.id, seed: provisional ? nil : item, preview: provisional ? item : nil)
    }
}

struct CVELink: View {
    @Environment(Library.self) private var library
    let item: CVE
    var metadata: String = ""
    var provisional = false

    var body: some View {
        let saved = library.isFavorite(item.id)
        NavigationLink(value: CVEDestination(item: item, provisional: provisional)) {
            CVERow(item: item, metadata: metadata, provisional: provisional)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: !saved) {
            if !provisional {
                Button {
                    library.toggleFavorite(item)
                } label: {
                    Label(saved ? "取消收藏" : "收藏", systemImage: saved ? "bookmark.slash" : "bookmark.fill")
                }
                .tint(saved ? Color.red : Color.intel)
            }
        }
        .contextMenu {
            if !provisional {
                Button {
                    library.toggleFavorite(item)
                } label: {
                    Label(saved ? "取消收藏" : "收藏", systemImage: saved ? "bookmark.slash" : "bookmark.fill")
                }
            }
            Button {
                UIPasteboard.general.string = item.id
            } label: {
                Label("复制 CVE 编号", systemImage: "doc.on.doc")
            }
        }
    }
}

struct FollowButton: View {
    @Environment(Library.self) private var library
    let shortName: String
    var name = ""

    var body: some View {
        let following = library.follows[shortName] != nil
        Button {
            library.toggleFollow(shortName, name: name)
        } label: {
            Label(following ? "已关注" : "关注", systemImage: following ? "checkmark" : "plus")
                .font(.subheadline.weight(.semibold))
                .fixedSize()
        }
        .buttonStyle(.bordered)
        .buttonBorderShape(.capsule)
        .tint(following ? Color.secondary : Color.intel)
        .accessibilityLabel("\(following ? "取消关注" : "关注") \(shortName)")
    }
}

struct RetryRow: View {
    let message: String
    let retry: () -> Void
    var body: some View {
        HStack {
            Text(message).font(.footnote).foregroundStyle(.secondary)
            Spacer()
            Button("重试", action: retry).buttonStyle(.bordered).fixedSize()
        }
    }
}
