import SwiftUI

final class Console: ObservableObject {
    @Published var lines: [String] = []

    func log(_ line: String) {
        DispatchQueue.main.async { self.lines.append(line) }
    }

    func clear() {
        DispatchQueue.main.async { self.lines.removeAll() }
    }
}

struct ContentView: View {
    @StateObject private var console = Console()
    @State private var connected = false
    @State private var escaped = false
    @State private var targetPath = "/private/var/mobile/Containers/Data/Application"
    @State private var selectedTab = 0

    var body: some View {
        TabView(selection: $selectedTab) {
            mainTab
                .tabItem { Label("Escape", systemImage: "lock.open") }
                .tag(0)

            browserTab
                .tabItem { Label("Browse", systemImage: "folder") }
                .tag(1)

            installTab
                .tabItem { Label("Install", systemImage: "arrow.down.app") }
                .tag(2)

            logTab
                .tabItem { Label("Log", systemImage: "terminal") }
                .tag(3)
        }
        .onAppear {
            hd_set_logger { line in
                if let line = line {
                    self.console.log(line)
                }
            }
        }
    }

    // MARK: - Main Tab

    var mainTab: some View {
        ScrollView {
            VStack(spacing: 16) {
                Text("TrollStore 2.0")
                    .font(.largeTitle.bold())
                    .padding(.top)

                Text("Sandbox Escape + Code Signing Bypass")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                GroupBox("Status") {
                    VStack(alignment: .leading, spacing: 8) {
                        statusRow("XPC Connection", connected ? "Connected" : "Not Connected", connected ? .green : .red)
                        statusRow("Sandbox Escape", escaped ? "Escaped" : "Sandboxed", escaped ? .green : .orange)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 4)
                }

                GroupBox("Actions") {
                    VStack(spacing: 12) {
                        Button {
                            connect()
                        } label: {
                            Label("Connect to VoiceShortcuts XPC", systemImage: "link")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(connected)

                        Button {
                            escapeSandbox()
                        } label: {
                            Label("Escape Sandbox (hotd0g)", systemImage: "lock.open")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .disabled(!connected || escaped)

                        Button {
                            runAll()
                        } label: {
                            Label("One-Tap: Connect + Escape", systemImage: "bolt.fill")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.purple)
                        .disabled(escaped)
                    }
                    .padding(.vertical, 4)
                }

                GroupBox("Device Info") {
                    Button {
                        DispatchQueue.global().async {
                            let info = hd_identity()
                            if let info = info as NSDictionary? {
                                console.log("\(info)")
                            }
                        }
                    } label: {
                        Label("Show Identity", systemImage: "info.circle")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .padding(.vertical, 4)
                }
            }
            .padding()
        }
    }

    // MARK: - Browser Tab

    var browserTab: some View {
        ScrollView {
            VStack(spacing: 16) {
                Text("File Browser")
                    .font(.title2.bold())
                    .padding(.top)

                TextField("Path", text: $targetPath)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .autocapitalization(.none)

                HStack(spacing: 8) {
                    Button("Containers") { targetPath = "/private/var/mobile/Containers/Data/Application" }
                    Button("Media") { targetPath = "/private/var/mobile/Media" }
                    Button("Library") { targetPath = "/private/var/mobile/Library" }
                }
                .buttonStyle(.bordered)
                .font(.caption)

                GroupBox("Grant Access") {
                    VStack(spacing: 12) {
                        Button {
                            grantPhotos()
                        } label: {
                            Label("Via PhotosFileProvider", systemImage: "photo")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(!connected)

                        Button {
                            grantFid()
                        } label: {
                            Label("Via LocalStorage (fid=)", systemImage: "internaldrive")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.indigo)
                        .disabled(!connected)
                    }
                    .padding(.vertical, 4)
                }

                GroupBox("Browse") {
                    VStack(spacing: 12) {
                        Button {
                            listDirectory()
                        } label: {
                            Label("List Directory", systemImage: "list.bullet")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .disabled(!connected)

                        Button {
                            checkStatus()
                        } label: {
                            Label("Check Access", systemImage: "checkmark.shield")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .disabled(!connected)
                    }
                    .padding(.vertical, 4)
                }
            }
            .padding()
        }
    }

    // MARK: - Install Tab

    var installTab: some View {
        ScrollView {
            VStack(spacing: 16) {
                Text("IPA Installer")
                    .font(.title2.bold())
                    .padding(.top)

                Image(systemName: "arrow.down.app.fill")
                    .font(.system(size: 60))
                    .foregroundStyle(.blue)
                    .padding()

                Text("Install IPAs permanently without revocation")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                GroupBox {
                    VStack(spacing: 12) {
                        Text("Stage 1: Sandbox Escape")
                            .font(.headline)
                        Text(escaped ? "✅ Sandbox escaped via hotd0g" : "⏳ Run escape from main tab first")
                            .foregroundStyle(escaped ? .green : .orange)

                        Divider()

                        Text("Stage 2: Code Signing Bypass")
                            .font(.headline)
                        Text("CVE-2026-43813 — CloudAttestation")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text("🔧 Implementation pending")
                            .foregroundStyle(.orange)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 4)
                }

                Text("The code signing bypass (CVE-2026-43813) needs to be integrated. Once both stages work, this tab will allow permanent IPA installation.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding()
            }
            .padding()
        }
    }

    // MARK: - Log Tab

    var logTab: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Console")
                    .font(.headline)
                Spacer()
                Button("Clear") { console.clear() }
                    .buttonStyle(.bordered)
                    .font(.caption)
            }
            .padding()

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(console.lines.enumerated()), id: \.offset) { i, line in
                            Text(line)
                                .font(.system(.caption2, design: .monospaced))
                                .id(i)
                        }
                    }
                    .padding(.horizontal)
                }
                .onChange(of: console.lines.count) {
                    if let last = console.lines.indices.last {
                        proxy.scrollTo(last, anchor: .bottom)
                    }
                }
            }
            .background(Color.black.opacity(0.05))
        }
    }

    // MARK: - Helpers

    func statusRow(_ label: String, _ value: String, _ color: Color) -> some View {
        HStack {
            Text(label)
                .font(.subheadline)
            Spacer()
            Text(value)
                .font(.subheadline.bold())
                .foregroundStyle(color)
        }
    }

    func connect() {
        console.log("[*] Connecting to VoiceShortcuts XPC...")
        DispatchQueue.global().async {
            hd_connect()
            DispatchQueue.main.async { connected = true }
            console.log("[+] Connected")
        }
    }

    func escapeSandbox() {
        console.log("[*] Escaping sandbox via PhotosFileProvider traversal...")
        DispatchQueue.global().async {
            hd_photos_grant("/private/var/mobile/Containers/Data/Application")
            DispatchQueue.main.async { escaped = true }
            console.log("[+] Sandbox escaped — R/W access to app containers")

            // Also grant Media and Library
            hd_photos_grant("/private/var/mobile/Media")
            console.log("[+] Media access granted")

            hd_fid_grant("/private/var/mobile/Library")
            console.log("[+] Library access granted")
        }
    }

    func runAll() {
        console.log("[*] One-tap: connecting + escaping...")
        DispatchQueue.global().async {
            hd_connect()
            DispatchQueue.main.async { connected = true }
            console.log("[+] Connected")

            hd_photos_grant("/private/var/mobile/Containers/Data/Application")
            DispatchQueue.main.async { escaped = true }
            console.log("[+] Containers escaped")

            hd_photos_grant("/private/var/mobile/Media")
            console.log("[+] Media escaped")

            hd_fid_grant("/private/var/mobile/Library")
            console.log("[+] Library escaped")

            console.log("[✓] Full sandbox escape complete")
        }
    }

    func grantPhotos() {
        console.log("[*] Granting via PhotosFileProvider: \(targetPath)")
        DispatchQueue.global().async {
            hd_photos_grant(targetPath)
            console.log("[+] PhotosFileProvider grant done")
        }
    }

    func grantFid() {
        console.log("[*] Granting via fid= LocalStorage: \(targetPath)")
        DispatchQueue.global().async {
            hd_fid_grant(targetPath)
            console.log("[+] fid= grant done")
        }
    }

    func listDirectory() {
        console.log("[*] Listing: \(targetPath)")
        DispatchQueue.global().async {
            let result = hd_list(targetPath)
            if let result = result as NSDictionary? {
                console.log("\(result)")
            } else {
                console.log("[!] No result — access may not be granted yet")
            }
        }
    }

    func checkStatus() {
        console.log("[*] Checking: \(targetPath)")
        DispatchQueue.global().async {
            let result = hd_status(targetPath)
            if let result = result as NSDictionary? {
                console.log("\(result)")
            } else {
                console.log("[!] Cannot stat path")
            }
        }
    }
}
