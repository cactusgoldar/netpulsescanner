import SwiftUI

struct ContentView: View {
    @StateObject private var viewModel = ScannerViewModel()

    var body: some View {
        TabView {
            ScannerTabView(viewModel: viewModel)
                .tabItem {
                    Label("اسکنر", systemImage: "dot.radiowaves.left.and.right")
                }

            SingleProbeView()
                .tabItem {
                    Label("تست تکی", systemImage: "stethoscope")
                }

            GuideView()
                .tabItem {
                    Label("راهنما", systemImage: "book.closed")
                }
        }
        .environment(\.layoutDirection, .rightToLeft)
        .overlay(alignment: .bottom) {
            if let toast = viewModel.toastMessage {
                Text(toast)
                    .font(.subheadline.weight(.medium))
                    .foregroundColor(.white)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(Color(.secondarySystemBackground).opacity(0.95), in: Capsule())
                    .overlay(Capsule().stroke(Color.accentColor.opacity(0.6), lineWidth: 1))
                    .shadow(radius: 8)
                    .padding(.bottom, 64)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
    }
}
