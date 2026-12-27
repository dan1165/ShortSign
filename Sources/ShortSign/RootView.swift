import Foundation
import Observation
import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct RootView: View {
    @State private var model = SignModel()
    @State private var isPicking = false
    @AppStorage("showCertificateSetup") private var showCertificateSetup = true
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        NavigationStack {
            List {
                header
                if let error = model.error {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                    }
                }
                if model.certificateTrusted == false && showCertificateSetup {
                    certificateSection
                }
                shortcutsSection
                if !model.shortcuts.isEmpty {
                    actionSection
                }
                finePrint
            }
            .navigationTitle("ShortSign")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    NavigationLink {
                        SettingsView()
                    } label: {
                        Image(systemName: "gearshape")
                    }
                }
            }
            .fileImporter(
                isPresented: $isPicking,
                allowedContentTypes: [.item],
                allowsMultipleSelection: true
            ) { result in
                switch result {
                case .success(let urls):
                    model.add(urls)
                case .failure(let error):
                    model.error = error.localizedDescription
                }
            }
            .onOpenURL { url in
                if url.isFileURL {
                    model.add([url])
                }
            }
            .sheet(item: $model.shareItem) { item in
                ShareSheet(items: item.urls)
            }
            .task {
                model.refreshCertificateTrust()
            }
            .onChange(of: scenePhase) { _, phase in
                if phase == .active {
                    model.refreshCertificateTrust()
                }
            }
        }
    }

    private var header: some View {
        Section {
            VStack(alignment: .leading, spacing: 6) {
                Text("Sign shortcuts on this iPhone")
                    .font(.title2.bold())
                Text("On-device. No Mac, server or Apple ID.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .padding(.vertical, 4)
        }
    }

    private var certificateSection: some View {
        Section {
            Button {
                model.shareCertificate()
            } label: {
                Label("Install Certificate", systemImage: "checkmark.seal")
            }
        } header: {
            Text("Certificate")
        } footer: {
            Text("Save it to Files, tap the profile, install it, then enable full trust in Settings › General › About › Certificate Trust Settings. This section disappears when the certificate is installed.")
        }
    }

    private var shortcutsSection: some View {
        Section {
            if model.shortcuts.isEmpty {
                Text("No shortcuts selected")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(model.shortcuts) { item in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.name)
                        Text(item.wasSigned
                             ? "\(item.actionCount) actions · \(item.source) · will re-sign"
                             : "\(item.actionCount) actions · \(item.source)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .onDelete { model.remove(at: $0) }
                .deleteDisabled(model.isSigning)
            }
            Button {
                isPicking = true
            } label: {
                Label("Choose Shortcut Files", systemImage: "doc.badge.plus")
            }
            .disabled(model.isSigning || model.isDownloading)
            HStack(spacing: 8) {
                TextField("https://example.com/My.shortcut", text: $model.urlText)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                if model.isDownloading {
                    ProgressView()
                    Button {
                        model.cancelDownload()
                    } label: {
                        Image(systemName: "xmark.circle")
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Cancel download")
                } else {
                    Button {
                        model.download()
                    } label: {
                        Image(systemName: "arrow.down.circle")
                    }
                    .buttonStyle(.borderless)
                    .disabled(!model.canDownload)
                    .accessibilityLabel("Download shortcut")
                }
            }
        } header: {
            Text("Shortcuts")
        } footer: {
            Text("Unsigned or signed .shortcut, .wflow or plist. Signed files are extracted and re-signed. Swipe to remove.")
        }
    }

    private var actionSection: some View {
        Section {
            if model.signedURLs.isEmpty {
                Button {
                    model.signAll()
                } label: {
                    HStack {
                        Label(
                            model.shortcuts.count == 1
                                ? "Sign Shortcut"
                                : "Sign \(model.shortcuts.count) Shortcuts",
                            systemImage: "signature"
                        )
                        Spacer()
                        if model.isSigning {
                            if !model.signProgress.isEmpty {
                                Text(model.signProgress)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            ProgressView()
                        }
                    }
                }
                .disabled(!model.canSign)
            } else {
                Button {
                    model.shareSigned()
                } label: {
                    Label("Share Again", systemImage: "square.and.arrow.up")
                }
            }
        } footer: {
            if !model.signedURLs.isEmpty {
                Text("Choose Shortcuts, or save the files to Files and tap them.")
            }
        }
    }

    private var finePrint: some View {
        Section {
            Text("Self-signed: shortcuts import only on devices that trust your certificate. The key is generated on this device. For public sharing, import first, then use Shortcuts → Copy iCloud Link.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }
}

struct ShortcutItem: Identifiable, Sendable {
    let id = UUID()
    let name: String
    let actionCount: Int
    let plist: Data
    let source: String
    let wasSigned: Bool
}

struct ShareItem: Identifiable {
    let id = UUID()
    let urls: [URL]
}

@MainActor
@Observable
final class SignModel {
    var shortcuts: [ShortcutItem] = []
    var signedURLs: [URL] = []
    var shareItem: ShareItem?
    var isSigning = false
    var signProgress = ""
    var error: String?
    var urlText = ""
    var isDownloading = false
    var certificateTrusted: Bool?
    private var downloadTask: Task<Void, Never>?
    private var signedDirectory: URL?

    private static let signedRoot = FileManager.default.temporaryDirectory
        .appendingPathComponent("ShortSignSigned", isDirectory: true)

    var canDownload: Bool {
        !urlText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !isDownloading
            && !isSigning
    }

    var canSign: Bool {
        !shortcuts.isEmpty && !isSigning && !isDownloading
    }

    func refreshCertificateTrust() {
        Task {
            let trusted = await Task.detached {
                ShortcutSigner.isCertificateTrusted()
            }.value
            certificateTrusted = trusted
        }
    }

    func shareCertificate() {
        guard let certificate = ShortcutFile.certificate else {
            error = "The signing certificate is missing."
            return
        }
        shareItem = ShareItem(urls: [certificate])
    }

    func shareSigned() {
        if !signedURLs.isEmpty {
            shareItem = ShareItem(urls: signedURLs)
        }
    }

    private func resetSignedFiles() {
        signedURLs = []
        if let directory = signedDirectory {
            try? FileManager.default.removeItem(at: directory)
        }
        signedDirectory = nil
    }

    func add(_ urls: [URL]) {
        for url in urls {
            let accessing = url.startAccessingSecurityScopedResource()
            defer { if accessing { url.stopAccessingSecurityScopedResource() } }

            do {
                let summary = try ShortcutSigner.summarize(Data(contentsOf: url))
                shortcuts.append(ShortcutItem(
                    name: summary.name,
                    actionCount: summary.actionCount,
                    plist: summary.plist,
                    source: url.lastPathComponent,
                    wasSigned: summary.wasSigned
                ))
            } catch {
                self.error = "\(url.lastPathComponent): \(error.localizedDescription)"
            }
        }
        resetSignedFiles()
    }

    func remove(at offsets: IndexSet) {
        shortcuts.remove(atOffsets: offsets)
        resetSignedFiles()
    }

    func cancelDownload() {
        downloadTask?.cancel()
    }

    func download() {
        let text = urlText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard
            let url = URL(string: text),
            url.scheme?.lowercased() == "https",
            url.host != nil
        else {
            error = "Enter a valid https:// URL."
            return
        }

        error = nil
        isDownloading = true
        downloadTask?.cancel()
        downloadTask = Task {
            defer {
                isDownloading = false
                downloadTask = nil
            }
            do {
                let data = try await LimitedDownload().fetch(url)
                try Task.checkCancellation()
                let summary = try ShortcutSigner.summarize(data)
                shortcuts.append(ShortcutItem(
                    name: summary.name,
                    actionCount: summary.actionCount,
                    plist: summary.plist,
                    source: url.host ?? "URL",
                    wasSigned: summary.wasSigned
                ))
                resetSignedFiles()
                urlText = ""
            } catch is CancellationError {
                // User cancelled the download.
            } catch let urlError as URLError where urlError.code == .cancelled {
                // User cancelled the download.
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    func signAll() {
        guard !shortcuts.isEmpty else { return }
        let items = shortcuts
        isSigning = true
        error = nil
        signProgress = ""
        resetSignedFiles()

        Task {
            defer {
                isSigning = false
                signProgress = ""
            }
            var urls: [URL] = []
            do {
                let directory = try makeSignedDirectory()
                for (index, item) in items.enumerated() {
                    signProgress = items.count > 1 ? "\(index + 1)/\(items.count)" : ""
                    do {
                        let data = try await Task.detached {
                            try ShortcutSigner.sign(item.plist)
                        }.value
                        urls.append(try write(data, name: item.name, in: directory))
                    } catch {
                        throw SignItemError(name: item.name, reason: error.localizedDescription)
                    }
                }
                signedURLs = urls
                shareItem = ShareItem(urls: urls)
            } catch {
                resetSignedFiles()
                self.error = error.localizedDescription
            }
        }
    }

    private func makeSignedDirectory() throws -> URL {
        let root = Self.signedRoot
        try? FileManager.default.removeItem(at: root)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let directory = root.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        signedDirectory = directory
        return directory
    }

    private func write(_ data: Data, name: String, in directory: URL) throws -> URL {
        let forbidden = CharacterSet(charactersIn: "/\\:")
        var safeName = name.components(separatedBy: forbidden).joined(separator: "-")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if safeName.isEmpty {
            safeName = "Shortcut"
        }
        safeName = String(safeName.prefix(100))
        var url = directory.appendingPathComponent("\(safeName).shortcut")
        var counter = 2
        while FileManager.default.fileExists(atPath: url.path) {
            url = directory.appendingPathComponent("\(safeName) (\(counter)).shortcut")
            counter += 1
        }
        try data.write(to: url, options: .atomic)
        return url
    }
}

/// Downloads a response into memory while enforcing a maximum size and
/// supporting task cancellation.
private final class LimitedDownload: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    static let maxBytes = 32 * 1024 * 1024

    private let lock = NSLock()
    private var buffer = Data()
    private var continuation: CheckedContinuation<Data, Error>?
    private var session: URLSession?
    private var failure: Error?
    private var finished = false

    func fetch(_ url: URL) async throws -> Data {
        var request = URLRequest(url: url)
        request.timeoutInterval = 30
        request.cachePolicy = .reloadIgnoringLocalCacheData

        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 30
        configuration.timeoutIntervalForResource = 120
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        let session = URLSession(configuration: configuration, delegate: self, delegateQueue: queue)
        lock.lock()
        self.session = session
        lock.unlock()

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                lock.lock()
                self.continuation = continuation
                lock.unlock()
                session.dataTask(with: request).resume()
            }
        } onCancel: {
            self.cancel()
        }
    }

    private func cancel() {
        lock.lock()
        let session = self.session
        lock.unlock()
        session?.invalidateAndCancel()
    }

    private func finish(_ result: Result<Data, Error>?) {
        lock.lock()
        guard !finished, let continuation = continuation else {
            lock.unlock()
            return
        }
        finished = true
        self.continuation = nil
        let session = self.session
        self.session = nil
        let outcome = result ?? .success(buffer)
        lock.unlock()
        if let session {
            session.finishTasksAndInvalidate()
        }
        continuation.resume(with: outcome)
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
    ) {
        guard let http = response as? HTTPURLResponse else {
            setFailure(DownloadError.invalidResponse)
            completionHandler(.cancel)
            return
        }
        if !(200..<300).contains(http.statusCode) {
            setFailure(DownloadError.badStatus(http.statusCode))
            completionHandler(.cancel)
            return
        }
        if http.expectedContentLength > Int64(Self.maxBytes) {
            setFailure(DownloadError.tooLarge)
            completionHandler(.cancel)
            return
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        if buffer.count + data.count > Self.maxBytes {
            failure = DownloadError.tooLarge
            lock.unlock()
            session.invalidateAndCancel()
            return
        }
        buffer.append(data)
        lock.unlock()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        let recorded = failure
        lock.unlock()
        if let recorded {
            finish(.failure(recorded))
        } else if let error {
            if (error as? URLError)?.code == .cancelled {
                finish(.failure(CancellationError()))
            } else {
                finish(.failure(error))
            }
        } else {
            finish(nil)
        }
    }

    private func setFailure(_ error: Error) {
        lock.lock()
        failure = error
        lock.unlock()
    }
}

enum DownloadError: LocalizedError {
    case invalidResponse
    case badStatus(Int)
    case tooLarge

    var errorDescription: String? {
        switch self {
        case .invalidResponse:
            "The server response was not valid."
        case .badStatus(let status):
            "The server returned HTTP \(status)."
        case .tooLarge:
            "The shortcut file is too large."
        }
    }
}

private struct SignItemError: LocalizedError {
    let name: String
    let reason: String

    var errorDescription: String? {
        "Couldn't sign \(name): \(reason)"
    }
}

/// UIActivityViewController so ShortSign can hand files to other apps.
struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}
