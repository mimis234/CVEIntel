import Foundation

/// Decides whether a CVE description is already Chinese and which Chinese
/// script the device prefers. Pure Foundation so it also builds on Linux.
enum DescriptionLanguage {
    /// True when Han characters dominate the text. Japanese and Korean text
    /// can contain Han characters too, so kana or Hangul always disqualifies.
    static func isChinese(_ text: String) -> Bool {
        var han = 0, kana = 0, hangul = 0, latin = 0, other = 0
        for scalar in text.unicodeScalars {
            switch scalar.value {
            case 0x4E00...0x9FFF, 0x3400...0x4DBF, 0xF900...0xFAFF, 0x20000...0x2EBEF:
                han += 1
            case 0x3040...0x30FF, 0x31F0...0x31FF:
                kana += 1
            case 0xAC00...0xD7AF, 0x1100...0x11FF, 0x3130...0x318F:
                hangul += 1
            case 0x41...0x5A, 0x61...0x7A, 0xC0...0x24F:
                latin += 1
            default:
                if CharacterSet.letters.contains(scalar) { other += 1 }
            }
        }
        guard han >= 2, kana == 0, hangul == 0 else { return false }
        // Keep English sentences that only mention a Chinese product name in English.
        return Double(han) / Double(han + latin + other) >= 0.25
    }

    /// Simplified Chinese unless the device already prefers Traditional Chinese.
    static func targetIdentifier(preferred: [String]) -> String {
        guard let chinese = preferred.first(where: { $0.lowercased().hasPrefix("zh") })?.lowercased() else {
            return "zh-Hans"
        }
        if chinese.contains("hant") || chinese.contains("-tw") || chinese.contains("-hk") || chinese.contains("-mo") {
            return "zh-Hant"
        }
        return "zh-Hans"
    }
}

/// Stable cache key for a translation. Swift's `Hasher` is randomized per
/// process, so a fixed FNV-1a fingerprint keeps persisted keys valid across
/// launches and invalidates them when the publisher edits the description.
enum TranslationCacheKey {
    static func make(id: String, source: String) -> String {
        var hash: UInt64 = 0xcbf29ce484222325
        for byte in source.utf8 {
            hash ^= UInt64(byte)
            hash = hash &* 0x100000001b3
        }
        return id + "#" + String(hash, radix: 16)
    }
}
