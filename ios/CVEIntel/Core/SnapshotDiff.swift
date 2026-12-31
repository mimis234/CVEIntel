import Foundation

/// Human readable differences between two revisions of the same CVE record.
/// Kept free of SwiftData so it can be unit tested on Linux.
enum SnapshotDiff {
    static func changes(old: CVE, new: CVE) -> [String] {
        var result: [String] = []
        if let before = old.cvss, let after = new.cvss {
            if abs(before - after) >= 0.05 {
                result.append("CVSS \(score(before)) → \(score(after))")
            }
        } else if old.cvss == nil, let after = new.cvss {
            result.append("新增 CVSS \(score(after))")
        }
        if old.kev != true, new.kev == true { result.append("新增 KEV 收录") }
        if old.kev == true, new.kev != true { result.append("KEV 标记已移除") }
        if let before = old.epss, let after = new.epss {
            if abs(before - after) >= 0.05 {
                result.append("EPSS \(percent(before)) → \(percent(after))")
            }
        } else if old.epss == nil, let after = new.epss, after >= 0.01 {
            result.append("新增 EPSS \(percent(after))")
        }
        if old.title != new.title, !new.title.isEmpty { result.append("标题已更新") }
        if old.summary != new.summary, !new.summary.isEmpty { result.append("漏洞描述已更新") }
        if old.products != new.products { result.append("影响产品已更新") }
        if old.cwes != new.cwes { result.append("CWE 分类已更新") }
        if old.cpes != new.cpes { result.append("CPE 列表已更新") }
        if old.references != new.references { result.append("参考链接已更新") }
        if old.solutions != new.solutions { result.append("修复建议已更新") }
        return result
    }

    static func summary(old: CVE, new: CVE) -> String {
        let list = changes(old: old, new: new)
        return list.isEmpty ? "内容已更新" : list.joined(separator: "；")
    }

    private static func score(_ value: Double) -> String {
        String(format: "%.1f", value)
    }

    private static func percent(_ value: Double) -> String {
        String(format: "%.1f%%", value * 100)
    }
}
