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

                GroupBox("Keychain Inspector") {
                    VStack(spacing: 12) {
                        Button {
                            inspectKeychain()
                        } label: {
                            Label("Read Keychain Database", systemImage: "key.fill")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.green)
                        .disabled(!escaped)

                        Button {
                            readAmfiSysctl()
                        } label: {
                            Label("Read AMFI Sysctl", systemImage: "lock.shield")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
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

                        Text("Stage 2: AMFI XPC Trust Registration")
                            .font(.headline)
                        Text("Direct XPC call to com.apple.amfi.nsxpc")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 4)
                }

                GroupBox("AMFI XPC") {
                    VStack(spacing: 10) {
                        Button(action: probeAmfiXpc) {
                            Label("Probe AMFI Service", systemImage: "antenna.radiowaves.left.and.right")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.blue)

                        Text("Connects to com.apple.amfi.nsxpc. Calls getSEPState and getStagedProfile to test if the XPC service responds from our sandbox context.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)

                        Divider()

                        Button(action: registerAmfiTrust) {
                            Label("Register Trust (TeamID)", systemImage: "checkmark.seal")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)

                        Text("Calls setTrustForTeamID to register a self-signed identity with AMFI. If accepted, apps signed with this team ID pass code-signing validation.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }

                Text("Path 1: AMFI XPC direct calls. From hotd0g's escaped sandbox, connect to the AMFI NSXPC service and attempt to register trust for a self-signed identity. Probe first to confirm the service responds, then attempt trust registration.")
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

    func inspectKeychain() {
        console.log("[*] Reading keychain database...")
        DispatchQueue.global().async {
            let result = hd_read_keychain()
            guard let dict = result as NSDictionary? else {
                console.log("[!] No result from keychain read")
                return
            }

            if dict["ok"] as? Bool == true {
                console.log("[+] Keychain DB: \(dict["path"] ?? "?")")
                console.log("    SQLite: \(dict["isSQLite"] ?? false)")
                console.log("    Page size: \(dict["pageSize"] ?? 0)")
                console.log("    Total pages: \(dict["totalPages"] ?? 0)")
                console.log("    Schema version: \(dict["schemaVersion"] ?? 0)")
                console.log("    File size: \(dict["fileSize"] ?? 0)")

                if let tables = dict["tables"] as? [String] {
                    console.log("[+] Tables found: \(tables.count)")
                    for t in tables {
                        console.log("    \(t)")
                    }
                }

                if let hits = dict["signingKeyHits"] as? [[String: Any]], !hits.isEmpty {
                    console.log("[!] SIGNING KEY HITS in first page: \(hits.count)")
                    for h in hits {
                        console.log("    [\(h["needle"] ?? "")] @\(h["offset"] ?? 0): \(h["context"] ?? "")")
                    }
                } else {
                    console.log("[*] No signing key strings in first page")
                }

                if let deep = dict["deepScanHits"] as? [[String: Any]], !deep.isEmpty {
                    console.log("[!] DEEP SCAN HITS: \(deep.count)")
                    for h in deep {
                        console.log("    [\(h["needle"] ?? "")] @\(h["fileOffset"] ?? 0): \(h["context"] ?? "")")
                    }
                } else {
                    console.log("[*] No signing key strings in deep scan")
                }
            } else {
                console.log("[!] Keychain read failed: \(dict["error"] ?? "unknown")")
                console.log("    Status: \(dict["status"] ?? [:])")
            }
        }
    }

    func readAmfiSysctl() {
        console.log("[*] Reading AMFI sysctl values...")
        DispatchQueue.global().async {
            let result = hd_read_amfi_sysctl()
            if let dict = result as NSDictionary? {
                console.log("[+] AMFI Sysctl:")
                console.log("    developer_mode_status: \(dict["developer_mode_status"] ?? "?")")
                console.log("    developer_mode_resolved: \(dict["developer_mode_resolved"] ?? "?")")
            }
        }
    }

    func probeAmfiXpc() {
        console.log("[*] Probing com.apple.amfi.nsxpc...")
        DispatchQueue.global().async {
            let result = hd_amfi_xpc_probe()
            guard let dict = result as NSDictionary? else {
                console.log("[!] No result from AMFI XPC probe")
                return
            }

            console.log("[+] AMFI XPC Probe Results:")
            console.log("    Service: \(dict["service"] ?? "?")")
            console.log("    Connection created: \(dict["connectionCreated"] ?? false)")
            console.log("    Resumed: \(dict["resumed"] ?? false)")
            console.log("    Proxy obtained: \(dict["proxyObtained"] ?? false)")
            console.log("    Interrupted: \(dict["interrupted"] ?? false)")

            if let reason = dict["interruptReason"] as? String {
                console.log("    Interrupt reason: \(reason)")
            }

            if let sep = dict["getSEPState"] as? [String: Any] {
                console.log("    getSEPState:")
                console.log("        ok: \(sep["ok"] ?? false)")
                if let state = sep["state"] as? [String: Any] {
                    console.log("        state: \(state)")
                }
                if let err = sep["error"] as? String {
                    console.log("        error: \(err)")
                }
            }

            if let prof = dict["getStagedProfile"] as? [String: Any] {
                console.log("    getStagedProfile:")
                console.log("        ok: \(prof["ok"] ?? false)")
                if let has = prof["hasProfile"] as? Bool {
                    console.log("        hasProfile: \(has)")
                }
                if let size = prof["profileSize"] as? Int {
                    console.log("        profileSize: \(size)")
                }
                if let err = prof["error"] as? String {
                    console.log("        error: \(err)")
                }
            }

            if let err = dict["error"] as? String {
                console.log("[!] Probe error: \(err)")
            }

            console.log("[+] Probe complete — check results above")
        }
    }

    func registerAmfiTrust() {
        console.log("[*] Attempting AMFI setTrustForTeamID...")
        console.log("[*] Using team ID: TS2LOCAL00001")
        DispatchQueue.global().async {
            let result = hd_amfi_set_trust("TS2LOCAL00001")
            guard let dict = result as NSDictionary? else {
                console.log("[!] No result from AMFI set trust")
                return
            }

            if dict["ok"] as? Bool == true {
                console.log("[+] setTrustForTeamID call ACCEPTED")
                if let note = dict["note"] as? String {
                    console.log("    \(note)")
                }
                console.log("[!] This is significant — AMFI accepted the trust registration")
            } else {
                console.log("[!] setTrustForTeamID REJECTED")
                if let err = dict["error"] as? String {
                    console.log("    Error: \(err)")
                }
                if let pe = dict["proxyError"] as? String {
                    console.log("    Proxy error: \(pe)")
                }
            }
        }
    }
}
