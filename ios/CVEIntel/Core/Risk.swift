import Foundation

/// Disposal priority for a CVE, derived only from local data.
/// Lower raw values are more urgent, so `p0 < p1` means "more severe".
enum RiskTier: Int, CaseIterable, Comparable, Sendable {
    case p0 = 0
    case p1 = 1
    case p2 = 2
    case p3 = 3

    static func < (lhs: RiskTier, rhs: RiskTier) -> Bool { lhs.rawValue < rhs.rawValue }

    var badge: String { "P\(rawValue)" }

    var title: String {
        switch self {
        case .p0: return "立即处置"
        case .p1: return "重点关注"
        case .p2: return "一般"
        case .p3: return "低危"
        }
    }

    /// Critical and high severity land in the focused views.
    var focused: Bool { self <= .p1 }
}

enum Risk {
    /// P0: KEV listed, CVSS >= 9.0, or CVSS >= 7.0 with EPSS >= 0.5.
    /// P1: CVSS >= 7.0. P2: CVSS >= 4.0. P3: everything else, including unrated.
    static func tier(cvss: Double?, kev: Bool?, epss: Double?) -> RiskTier {
        if kev == true { return .p0 }
        guard let cvss else { return .p3 }
        if cvss >= 9 { return .p0 }
        if cvss >= 7 { return (epss ?? 0) >= 0.5 ? .p0 : .p1 }
        if cvss >= 4 { return .p2 }
        return .p3
    }

    /// Explains why an entry is sorted where it is: CVSS plus bonuses.
    static func priority(cvss: Double?, kev: Bool?, epss: Double?, followed: Bool,
                         published: Date?, now: Date = Date()) -> Double {
        var score = cvss ?? 0
        if kev == true { score += 2 }
        score += (epss ?? 0) * 2
        if followed { score += 0.5 }
        if let published, published <= now, now.timeIntervalSince(published) <= 7 * 86_400 { score += 0.5 }
        return score
    }

    /// Human readable reasons behind a risk priority score, shown on detail pages.
    static func priorityFactors(cvss: Double?, kev: Bool?, epss: Double?, followed: Bool,
                                published: Date?, now: Date = Date()) -> [String] {
        var factors: [String] = []
        if let cvss { factors.append(String(format: "CVSS %.1f", cvss)) }
        if kev == true { factors.append("KEV +2.0") }
        if let epss, epss > 0 { factors.append(String(format: "EPSS +%.2f", epss * 2)) }
        if followed { factors.append("已关注 CNA +0.5") }
        if let published, published <= now, now.timeIntervalSince(published) <= 7 * 86_400 {
            factors.append("7 天内发布 +0.5")
        }
        return factors
    }

    /// True when a revision makes the CVE more urgent than before.
    static func escalated(old: CVE, new: CVE) -> Bool {
        let before = tier(cvss: old.cvss, kev: old.kev, epss: old.epss)
        let after = tier(cvss: new.cvss, kev: new.kev, epss: new.epss)
        if after < before { return true }
        if new.kev == true, old.kev != true { return true }
        if let oldEPSS = old.epss, let newEPSS = new.epss, newEPSS >= 0.1 {
            if oldEPSS < 0.1 || newEPSS >= oldEPSS * 2 { return true }
        }
        return false
    }
}

extension CVE {
    var riskTier: RiskTier { Risk.tier(cvss: cvss, kev: kev, epss: epss) }
    var isFocusedRisk: Bool { riskTier.focused }
}

/// Short one line risk description used in the local activity log.
enum RiskLine {
    static func text(for item: CVE) -> String {
        var parts: [String] = []
        if let cvss = item.cvss { parts.append(String(format: "CVSS %.1f", cvss)) }
        if item.kev == true { parts.append("KEV") }
        if let epss = item.epss { parts.append(String(format: "EPSS %.1f%%", epss * 100)) }
        parts.append("\(item.riskTier.badge) \(item.riskTier.title)")
        return parts.joined(separator: " · ")
    }
}
