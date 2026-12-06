import Foundation
import CoreGraphics
import ApplicationServices

// OpenDesk macOS Native Input & Accessibility Helper
// Compile universal binary on macOS:
//   swiftc -O deploy/macos/opendesk-helper.swift -o deploy/macos/opendesk-helper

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

func handleCommand(_ cmd: InputCommand) {
    let pt = CGPoint(x: cmd.x ?? 0, y: cmd.y ?? 0)
    switch cmd.op {
    case "move":
        if let ev = CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: pt, mouseButton: .left) {
            ev.post(tap: .cghidEventTap)
        }
    case "mousedown":
        let (etype, mbtn) = mouseTypes(for: cmd.btn, down: true)
        if let ev = CGEvent(mouseEventSource: nil, mouseType: etype, mouseCursorPosition: pt, mouseButton: mbtn) {
            ev.post(tap: .cghidEventTap)
        }
    case "mouseup":
        let (etype, mbtn) = mouseTypes(for: cmd.btn, down: false)
        if let ev = CGEvent(mouseEventSource: nil, mouseType: etype, mouseCursorPosition: pt, mouseButton: mbtn) {
            ev.post(tap: .cghidEventTap)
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
            ev.post(tap: .cghidEventTap)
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
            ev.post(tap: .cghidEventTap)
        }
    case "special":
        if cmd.action == "alt-tab" {
            // Command+Tab app switcher on macOS
            if let down = CGEvent(keyboardEventSource: nil, virtualKey: 0x30, keyDown: true),
               let up = CGEvent(keyboardEventSource: nil, virtualKey: 0x30, keyDown: false) {
                down.flags = [.maskCommand]
                up.flags = [.maskCommand]
                down.post(tap: .cghidEventTap)
                up.post(tap: .cghidEventTap)
            }
        }
    default:
        break
    }
}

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
