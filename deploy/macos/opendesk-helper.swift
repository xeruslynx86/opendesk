import Foundation
import AppKit
import CoreGraphics
import ApplicationServices
import Darwin

// OpenDesk macOS Native Input & Accessibility Helper
// Compile universal binary on macOS:
//   swiftc -O deploy/macos/opendesk-helper.swift -o deploy/macos/opendesk-helper

let OPENDESK_EVENT_MAGIC: Int64 = 0x4F44_534B // "ODSK"

struct InputCommand: Decodable {
    let op: String
    let x: Double?
    let y: Double?
    let btn: String?
    let deltaX: Int32?
    let deltaY: Int32?
    let keyCode: Int?
    let unicode: String?
    let down: Bool?
    let cmd: Bool?
    let opt: Bool?
    let ctrl: Bool?
    let shift: Bool?
    let action: String?
    let locked: Bool?
    let enabled: Bool?
    let reqId: String?
    let displayIndex: Int?
    let width: Int?
    let height: Int?
}

final class DisplayModeManager {
    static let shared = DisplayModeManager()
    private var savedDisplayId: CGDirectDisplayID?
    private var savedMode: CGDisplayMode?

    func setBestResolution(displayIndex: Int, reqW: Int, reqH: Int) -> String {
        var displayCount: UInt32 = 0
        var activeDisplays = [CGDirectDisplayID](repeating: 0, count: 16)
        CGGetActiveDisplayList(16, &activeDisplays, &displayCount)
        let idx = max(0, min(displayIndex, Int(displayCount) - 1))
        let displayId = displayCount > 0 ? activeDisplays[idx] : CGMainDisplayID()

        if savedDisplayId == nil, let cur = CGDisplayCopyDisplayMode(displayId) {
            savedDisplayId = displayId
            savedMode = cur
        }

        let options: CFDictionary = [kCGDisplayShowDuplicateLowResolutionModes: kCFBooleanTrue!] as CFDictionary
        guard let modes = CGDisplayCopyAllDisplayModes(displayId, options) as? [CGDisplayMode] else {
            return "ERR:NO_MODES"
        }

        let targetAspect = Double(reqW) / Double(max(1, reqH))
        var bestMode: CGDisplayMode?
        var bestScore = Double.greatestFiniteMagnitude

        for m in modes {
            if !m.isUsableForDesktopGUI() { continue }
            let w = m.width
            let h = m.height
            if w < 800 || h < 600 { continue }
            let aspect = Double(w) / Double(max(1, h))
            let score = Double(abs(w - reqW) + abs(h - reqH)) + abs(aspect - targetAspect) * 600.0
            if score < bestScore {
                bestScore = score
                bestMode = m
            }
        }

        guard let chosen = bestMode else { return "ERR:NO_MATCH" }
        var config: CGDisplayConfigRef?
        if CGBeginDisplayConfiguration(&config) != .success || config == nil {
            return "ERR:BEGIN_CFG"
        }
        CGConfigureDisplayWithDisplayMode(config, displayId, chosen, nil)
        let status = CGCompleteDisplayConfiguration(config, .forSession)
        if status != .success {
            return "ERR:APPLY_\(status.rawValue)"
        }
        return "OK:\(chosen.width)x\(chosen.height)"
    }

    func restore() {
        guard let did = savedDisplayId, let mode = savedMode else { return }
        var config: CGDisplayConfigRef?
        if CGBeginDisplayConfiguration(&config) == .success, config != nil {
            CGConfigureDisplayWithDisplayMode(config, did, mode, nil)
            CGCompleteDisplayConfiguration(config, .forSession)
        }
        savedDisplayId = nil
        savedMode = nil
    }
}

final class CursorWatcher {
    static let shared = CursorWatcher()
    private let lock = NSLock()
    private var enabled = false
    private var forceEmit = false
    private var started = false
    private var knownMap: [(Data, String)] = []

    private func ensureKnownCursors() {
        if !knownMap.isEmpty { return }
        let pairs: [(NSCursor, String)] = [
            (NSCursor.arrow, "default"),
            (NSCursor.iBeam, "text"),
            (NSCursor.pointingHand, "pointer"),
            (NSCursor.crosshair, "crosshair"),
            (NSCursor.resizeLeftRight, "ew-resize"),
            (NSCursor.resizeUpDown, "ns-resize"),
            (NSCursor.openHand, "grab"),
            (NSCursor.closedHand, "grabbing"),
            (NSCursor.operationNotAllowed, "not-allowed"),
        ]
        for (cur, name) in pairs {
            if let data = cur.image.tiffRepresentation {
                knownMap.append((data, name))
            }
        }
    }

    private func detectShape() -> String {
        ensureKnownCursors()
        guard let cur = NSCursor.currentSystem, let data = cur.image.tiffRepresentation else {
            return "default"
        }
        for (refData, name) in knownMap {
            if refData == data {
                return name
            }
        }
        return "default"
    }

    func setEnabled(_ value: Bool) {
        lock.lock()
        enabled = value
        if value { forceEmit = true }
        let needStart = !started
        started = true
        lock.unlock()

        if needStart {
            let t = Thread {
                var lastShape = ""
                while true {
                    self.lock.lock()
                    let isOn = self.enabled
                    let shouldForce = self.forceEmit
                    self.lock.unlock()

                    if !isOn {
                        Thread.sleep(forTimeInterval: 0.15)
                        continue
                    }
                    let shape = self.detectShape()
                    if shouldForce || shape != lastShape {
                        self.lock.lock()
                        self.forceEmit = false
                        self.lock.unlock()
                        lastShape = shape
                        print("CUR:\(shape)")
                        fflush(stdout)
                    }
                    Thread.sleep(forTimeInterval: 0.05)
                }
            }
            t.start()
        }
    }
}

final class InputBlocker {
    static let shared = InputBlocker()
    private let lock = NSLock()
    private var enabled = false
    private var eventTap: CFMachPort?
    private var runLoop: CFRunLoop?
    private var thread: Thread?

    func setBlocked(_ blocked: Bool) {
        lock.lock()
        let wasEnabled = enabled
        enabled = blocked
        let tap = eventTap
        lock.unlock()

        if blocked && !wasEnabled {
            startTapIfNeeded()
        } else if let tap = tap {
            CGEvent.tapEnable(tap: tap, enable: blocked)
        }
    }

    func isBlocked() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return enabled
    }

    func reenableTapIfNeeded() {
        lock.lock()
        let shouldEnable = enabled
        let tap = eventTap
        lock.unlock()
        if shouldEnable, let tap = tap {
            CGEvent.tapEnable(tap: tap, enable: true)
        }
    }

    private func startTapIfNeeded() {
        lock.lock()
        if eventTap != nil {
            if let tap = eventTap {
                CGEvent.tapEnable(tap: tap, enable: true)
            }
            lock.unlock()
            return
        }
        lock.unlock()

        let worker = Thread { [weak self] in
            guard let self = self else { return }
            let maskTypes: [CGEventType] = [
                .keyDown,
                .keyUp,
                .flagsChanged,
                .leftMouseDown,
                .leftMouseUp,
                .rightMouseDown,
                .rightMouseUp,
                .otherMouseDown,
                .otherMouseUp,
                .mouseMoved,
                .leftMouseDragged,
                .rightMouseDragged,
                .otherMouseDragged,
                .scrollWheel,
            ]
            var mask: CGEventMask = 0
            for t in maskTypes {
                mask |= (1 << t.rawValue)
            }

            let callback: CGEventTapCallBack = { _, type, event, _ in
                if type == .tapDisabledByTimeout || type == .tapDisabledByUserInput {
                    InputBlocker.shared.reenableTapIfNeeded()
                    return Unmanaged.passUnretained(event)
                }
                if !InputBlocker.shared.isBlocked() {
                    return Unmanaged.passUnretained(event)
                }
                // Allow OpenDesk's own injected remote operator events through while blocking physical input
                if event.getIntegerValueField(.eventSourceUserData) == OPENDESK_EVENT_MAGIC {
                    return Unmanaged.passUnretained(event)
                }
                return nil
            }

            guard let tap = CGEvent.tapCreate(
                tap: .cgSessionEventTap,
                place: .headInsertEventTap,
                options: .defaultTap,
                eventsOfInterest: mask,
                callback: callback,
                userInfo: nil
            ) else {
                return
            }

            let source = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0)
            let rl = CFRunLoopGetCurrent()

            self.lock.lock()
            self.eventTap = tap
            self.runLoop = rl
            let shouldEnable = self.enabled
            self.lock.unlock()

            CFRunLoopAddSource(rl, source, .commonModes)
            CGEvent.tapEnable(tap: tap, enable: shouldEnable)
            CFRunLoopRun()
        }
        lock.lock()
        thread = worker
        lock.unlock()
        worker.start()
    }
}

func postTaggedEvent(_ ev: CGEvent) {
    ev.setIntegerValueField(.eventSourceUserData, value: OPENDESK_EVENT_MAGIC)
    ev.post(tap: .cghidEventTap)
}

func postKeyChord(virtualKey: CGKeyCode, flags: CGEventFlags) {
    if let down = CGEvent(keyboardEventSource: nil, virtualKey: virtualKey, keyDown: true),
       let up = CGEvent(keyboardEventSource: nil, virtualKey: virtualKey, keyDown: false) {
        down.flags = flags
        up.flags = flags
        postTaggedEvent(down)
        postTaggedEvent(up)
    }
}

func lockScreenImmediately() {
    typealias SACLockScreenImmediateFn = @convention(c) () -> Void
    if let handle = dlopen("/System/Library/PrivateFrameworks/login.framework/login", RTLD_LAZY) {
        defer { dlclose(handle) }
        if let sym = dlsym(handle, "SACLockScreenImmediate") {
            let fn = unsafeBitCast(sym, to: SACLockScreenImmediateFn.self)
            fn()
            return
        }
    }
    // Fallback: macOS standard Lock Screen shortcut (Control + Command + Q)
    postKeyChord(virtualKey: 0x0C, flags: [.maskCommand, .maskControl])
}

func mouseTypes(for btn: String?, down: Bool) -> (CGEventType, CGMouseButton) {
    switch btn {
    case "right":
        return (down ? .rightMouseDown : .rightMouseUp, .right)
    case "middle":
        return (down ? .otherMouseDown : .otherMouseUp, .center)
    default:
        return (down ? .leftMouseDown : .leftMouseUp, .left)
    }
}

var activeMouseButton: String? = nil

func dragTypes(for btn: String) -> (CGEventType, CGMouseButton) {
    switch btn {
    case "right":
        return (.rightMouseDragged, .right)
    case "middle":
        return (.otherMouseDragged, .center)
    default:
        return (.leftMouseDragged, .left)
    }
}

func handleCommand(_ cmd: InputCommand) {
    let pt = CGPoint(x: cmd.x ?? 0, y: cmd.y ?? 0)
    switch cmd.op {
    case "move":
        if let held = activeMouseButton {
            let (etype, mbtn) = dragTypes(for: held)
            if let ev = CGEvent(mouseEventSource: nil, mouseType: etype, mouseCursorPosition: pt, mouseButton: mbtn) {
                postTaggedEvent(ev)
            }
        } else if let ev = CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: pt, mouseButton: .left) {
            postTaggedEvent(ev)
        }
    case "mousedown":
        activeMouseButton = cmd.btn ?? "left"
        let (etype, mbtn) = mouseTypes(for: cmd.btn, down: true)
        if let ev = CGEvent(mouseEventSource: nil, mouseType: etype, mouseCursorPosition: pt, mouseButton: mbtn) {
            postTaggedEvent(ev)
        }
    case "mouseup":
        activeMouseButton = nil
        let (etype, mbtn) = mouseTypes(for: cmd.btn, down: false)
        if let ev = CGEvent(mouseEventSource: nil, mouseType: etype, mouseCursorPosition: pt, mouseButton: mbtn) {
            postTaggedEvent(ev)
        }
    case "wheel":
        if let ev = CGEvent(
            scrollWheelEvent2Source: nil,
            units: .line,
            wheelCount: 2,
            wheel1: cmd.deltaY ?? 0,
            wheel2: cmd.deltaX ?? 0,
            wheel3: 0
        ) {
            postTaggedEvent(ev)
        }
    case "key":
        let isDown = cmd.down ?? true
        let kc = CGKeyCode(max(0, cmd.keyCode ?? 0))
        if let ev = CGEvent(keyboardEventSource: nil, virtualKey: kc, keyDown: isDown) {
            var flags: CGEventFlags = []
            if cmd.cmd == true { flags.insert(.maskCommand) }
            if cmd.opt == true { flags.insert(.maskAlternate) }
            if cmd.ctrl == true { flags.insert(.maskControl) }
            if cmd.shift == true { flags.insert(.maskShift) }
            ev.flags = flags
            if let uni = cmd.unicode, !uni.isEmpty, isDown {
                var chars = Array(uni.utf16)
                ev.keyboardSetUnicodeString(stringLength: chars.count, unicodeString: &chars)
            }
            postTaggedEvent(ev)
        }
    case "blockInput":
        InputBlocker.shared.setBlocked(cmd.locked ?? false)
    case "cursorWatch":
        CursorWatcher.shared.setEnabled(cmd.enabled ?? false)
    case "setResolution":
        let reqId = cmd.reqId ?? "0"
        let res = DisplayModeManager.shared.setBestResolution(
            displayIndex: cmd.displayIndex ?? 0,
            reqW: cmd.width ?? 1920,
            reqH: cmd.height ?? 1080
        )
        print("RES:\(reqId):\(res)")
        fflush(stdout)
    case "restoreResolution":
        DisplayModeManager.shared.restore()
    case "special":
        switch cmd.action {
        case "alt-tab":
            // Command+Tab app switcher
            postKeyChord(virtualKey: 0x30, flags: [.maskCommand])
        case "win-cmd":
            // Command+Space Spotlight launcher
            postKeyChord(virtualKey: 0x31, flags: [.maskCommand])
        case "print-screen":
            // Command+Shift+3 full screen capture
            postKeyChord(virtualKey: 0x14, flags: [.maskCommand, .maskShift])
        case "task-manager", "ctrl-alt-del":
            // Command+Option+Escape Force Quit Applications dialog
            postKeyChord(virtualKey: 0x35, flags: [.maskCommand, .maskAlternate])
        case "desktop-left":
            // Control+Left Arrow (switch macOS Space left)
            postKeyChord(virtualKey: 0x7B, flags: [.maskControl])
        case "desktop-right":
            // Control+Right Arrow (switch macOS Space right)
            postKeyChord(virtualKey: 0x7C, flags: [.maskControl])
        case "release-keys":
            // Release all macOS modifier keys cleanly
            for modCode: CGKeyCode in [0x37, 0x36, 0x3B, 0x3E, 0x3A, 0x3D, 0x38, 0x3C] {
                if let up = CGEvent(keyboardEventSource: nil, virtualKey: modCode, keyDown: false) {
                    up.flags = []
                    postTaggedEvent(up)
                }
            }
        case "lock-screen":
            lockScreenImmediately()
        default:
            break
        }
    default:
        break
    }
}

print("INFO:axTrusted=\(AXIsProcessTrusted())")
print("READY")
fflush(stdout)

let decoder = JSONDecoder()
while let line = readLine() {
    guard let data = line.data(using: .utf8),
          let cmd = try? decoder.decode(InputCommand.self, from: data) else {
        continue
    }
    handleCommand(cmd)
}
