import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// UIKit document picker.
///
/// SwiftUI's `.fileImporter` has a known issue on physical iPhones where files
/// can be highlighted in the picker but the selection never completes and the
/// callback is never called. Presenting `UIDocumentPickerViewController`
/// directly avoids that path.
///
/// `asCopy: true` copies the chosen files into the app's temporary directory,
/// so the returned URLs are readable without security-scoped access.
struct DocumentPicker: UIViewControllerRepresentable {
    let onPick: ([URL]) -> Void
    let onCancel: () -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.item], asCopy: true)
        picker.allowsMultipleSelection = true
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        private let parent: DocumentPicker

        init(_ parent: DocumentPicker) {
            self.parent = parent
        }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            parent.onPick(urls)
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            parent.onCancel()
        }
    }
}
