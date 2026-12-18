import SwiftUI

@main
struct TwentySevenWriteApp: App {
    init() { Bootstrap.up() }
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

enum Bootstrap {
    static func up() {
        /* Detect device and pick the right offsets file */
        var machine = [CChar](repeating: 0, count: 256)
        var size = machine.count
        sysctlbyname("hw.machine", &machine, &size, nil, 0)
        let hw = String(cString: machine)

        let ver = ProcessInfo.processInfo.operatingSystemVersion
        let major = ver.majorVersion
        let minor = ver.minorVersion

        let resource: String
        if major >= 27 {
            resource = "ios-27.1-a18"   /* original 27write offsets */
        } else {
            /* iOS 26.x — use our placeholder offsets */
            resource = "ios-26.5-a16"
        }

        NSLog("[27write] hw=%@ iOS=%d.%d resource=%@", hw, major, minor, resource)

        if let p = Bundle.main.path(forResource: resource, ofType: "json") {
            eng_init(p)
        } else {
            NSLog("[27write] ERROR: offsets file %@.json not found in bundle", resource)
        }

        /* Init trigger subsystem with defaults */
        var tcfg = trigger_cfg()
        trigger_defaults(&tcfg)
        trigger_init(&tcfg)
        NSLog("[27write] trigger subsystem ready")
    }
}
