import SwiftUI
import Translation
import NaturalLanguage

/// Shows the publisher's description and, on iOS 18 and later, an on-device
/// Chinese translation below it. Translations are cached per CVE and source
/// revision so they stay available offline and survive relaunches.
struct DescriptionSection: View {
    let id: String
    let summary: String

    var body: some View {
        if #available(iOS 18.0, *) {
            DescriptionSectionBody(id: id, summary: summary)
                .id(summary)
        } else {
            Section("漏洞描述") {
                Text(summary.isEmpty ? "发布方未提供描述。" : summary)
                    .lineSpacing(5)
                    .padding(.vertical, 5)
                    .textSelection(.enabled)
            }
        }
    }
}

@available(iOS 18.0, *)
private struct DescriptionSectionBody: View {
    private enum Phase: Equatable {
        case idle, running, done, failed(String)
    }

    @Environment(Library.self) private var library
    let id: String
    let summary: String

    @State private var config: TranslationSession.Configuration?
    @State private var translated: String?
    @State private var phase: Phase = .idle
    @State private var generation = 0

    private var source: String { summary.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var needsTranslation: Bool { !source.isEmpty && !DescriptionLanguage.isChinese(source) }
    private var target: String { DescriptionLanguage.targetIdentifier(preferred: Locale.preferredLanguages) }

    var body: some View {
        Section("漏洞描述") {
            Text(source.isEmpty ? "发布方未提供描述。" : source)
                .lineSpacing(5)
                .padding(.vertical, 5)
                .textSelection(.enabled)

            if let translated {
                Divider()
                VStack(alignment: .leading, spacing: 6) {
                    Label("中文翻译 · 机器翻译仅供参考，以原文为准", systemImage: "globe")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Color.intel)
                    Text(translated)
                        .lineSpacing(5)
                        .textSelection(.enabled)
                }
                .padding(.vertical, 5)
                .contextMenu {
                    Button {
                        UIPasteboard.general.string = translated
                    } label: {
                        Label("复制翻译", systemImage: "doc.on.doc")
                    }
                }
            } else if needsTranslation {
                translateRow
            }
        }
        .onChange(of: source, initial: true) { _, _ in restore() }
        .translationTask(config) { session in
            let text = source
            let token = generation
            do {
                // `translate` prompts for the language pack itself the first
                // time the pair is used. Do not call `prepareTranslation()`
                // here: with a nil source language it always throws
                // `unableToIdentifyLanguage` before any translation happens.
                let response = try await session.translate(text)
                await MainActor.run {
                    guard token == generation else { return }
                    translated = response.targetText
                    phase = .done
                    library.cacheTranslation(id: id, source: text, text: response.targetText)
                }
            } catch {
                await MainActor.run {
                    guard token == generation else { return }
                    phase = .failed(Self.message(for: error))
                }
            }
        }
    }

    private static func message(for error: Error) -> String {
        if TranslationError.unableToIdentifyLanguage ~= error {
            return "无法识别这段描述的语言，请稍后重试。"
        }
        if TranslationError.notInstalled ~= error {
            return "尚未下载中文语言包。请在系统弹出的提示中允许下载，完成后重试。"
        }
        if TranslationError.unsupportedLanguagePairing ~= error {
            return "系统不支持该语言到中文的翻译。"
        }
        if TranslationError.unsupportedSourceLanguage ~= error {
            return "系统不支持这段描述的源语言。"
        }
        if TranslationError.unsupportedTargetLanguage ~= error {
            return "系统不支持所选的中文变体。"
        }
        if TranslationError.alreadyCancelled ~= error {
            return "翻译已取消，可重试。"
        }
        if TranslationError.nothingToTranslate ~= error {
            return "没有可翻译的内容。"
        }
        if TranslationError.internalError ~= error {
            return "系统翻译引擎出错，请重试。"
        }
        return error.localizedDescription
    }

    @ViewBuilder private var translateRow: some View {
        switch phase {
        case .running:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("正在翻译为中文…").font(.footnote).foregroundStyle(.secondary)
            }
        case .failed(let message):
            VStack(alignment: .leading, spacing: 6) {
                Text("翻译未完成。\(message)").font(.footnote).foregroundStyle(.secondary)
                Button("重试翻译") { start() }
                    .buttonStyle(.borderless)
                    .font(.footnote.weight(.medium))
            }
        case .idle, .done:
            Button {
                start()
            } label: {
                Label("翻译为中文", systemImage: "translate")
            }
            .buttonStyle(.borderless)
        }
    }

    private func restore() {
        generation += 1
        translated = nil
        phase = .idle
        guard needsTranslation else { return }
        if let cached = library.translation(for: id, source: source) {
            translated = cached
            phase = .done
            return
        }
        if library.settings.autoTranslate { start() }
    }

    private func start() {
        guard needsTranslation else { return }
        phase = .running
        let text = source
        let preferTraditional = target == "zh-Hant"
        Task { @MainActor in
            let targetLanguage = await TranslationLanguages.chineseTarget(preferTraditional: preferTraditional)
            let sourceLanguage = TranslationLanguages.detectSource(text)
            if config != nil {
                config?.source = sourceLanguage
                config?.target = targetLanguage
                // Re-runs the translation task with the current text and pair.
                config?.invalidate()
            } else {
                config = TranslationSession.Configuration(source: sourceLanguage, target: targetLanguage)
            }
        }
    }
}

/// Resolves the language pair handed to `TranslationSession`. Kept outside the
/// view so the view body stays small and the logic is easy to reason about.
@available(iOS 18.0, *)
private enum TranslationLanguages {
    /// Best-effort source language of the description. Returning nil lets the
    /// framework identify it from the text itself.
    static func detectSource(_ text: String) -> Locale.Language? {
        let recognizer = NLLanguageRecognizer()
        recognizer.processString(text)
        guard let code = recognizer.dominantLanguage?.rawValue else { return nil }
        return Locale.Language(identifier: code)
    }

    /// Picks the Chinese variant the system actually supports instead of
    /// assuming an identifier, and falls back to the BCP-47 tag.
    static func chineseTarget(preferTraditional: Bool) async -> Locale.Language {
        let fallback = Locale.Language(identifier: preferTraditional ? "zh-Hant" : "zh-Hans")
        let supported = (try? await LanguageAvailability().supportedLanguages) ?? []
        let marker = preferTraditional ? "hant" : "hans"
        if let match = supported.first(where: { language in
            let id = language.maximalIdentifier.lowercased()
            return id.hasPrefix("zh") && id.contains(marker)
        }) {
            return match
        }
        return supported.first(where: { $0.maximalIdentifier.lowercased().hasPrefix("zh") }) ?? fallback
    }
}
