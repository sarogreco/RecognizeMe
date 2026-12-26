// SPDX-License-Identifier: GPL-3.0-only
//
//  AuthorizationDialogUnlocker.swift
//  RecognizeMe
//
//  Automatically answers macOS authorization dialogs while the desktop is unlocked:
//  detects a focused, empty password field owned by an Apple authorization process, runs the same
//  dual-verdict face authentication used on the lock screen, then types the escrowed password.
//
//  Limits:
//    - One attempt per dialog. A new attempt needs the sheet or authorization window to close
//      first, so a rejected (stale) password is never retried.
//    - On a Touch ID sheet, presses "Use Password…" first so that the password field exists.
//    - Any keystroke after the dialog appears cancels the attempt.
//    - Never runs while the session is locked (the lock-screen agent owns that case).
//
//  Disable with: defaults write ryo.RecognizeMe authorizationDialogUnlockEnabled -bool NO
//

import AppKit
import ApplicationServices
import CoreGraphics
import Darwin
import Foundation
import QuartzCore
@preconcurrency import Security
import Synchronization

@MainActor
final class AuthorizationDialogUnlocker {
    static let enabledDefaultsKey = "authorizationDialogUnlockEnabled"

    /// Executable names used only as a cheap pre-filter; the focus checker verifies signatures.
    private static let dialogExecutableNames: Set<String> = ["SecurityAgent", "coreautha"]
    private static let pollInterval: Duration = .milliseconds(300)
    private static let verificationWindowSeconds: CFTimeInterval = 5.0
    private static let maxAttempts = 3

    private let agent: LockScreenUnlockAgent
    private let checker: SystemPasswordFocusChecker
    private let injector: LockScreenPasswordInjector
    private let cameraFeed: any LockScreenCameraFeeding
    private let indicator = AuthorizationDialogIndicator()
    private var monitorTask: Task<Void, Never>?
    private var handledCurrentDialog = false
    private var dialogFirstSeenAt: CFTimeInterval?
    private var currentSheet: SheetProbe.Sheet?
    private var pressedUsePassword = false
    private var lastReportedFieldFailure = ""

    init(agent: LockScreenUnlockAgent, cameraFeed: any LockScreenCameraFeeding = LockScreenCameraFeed()) {
        let checker = SystemPasswordFocusChecker(target: .authorizationDialog)
        self.agent = agent
        self.checker = checker
        self.injector = LockScreenPasswordInjector(
            focusChecker: checker,
            initialLockUISettleMilliseconds: 0,
            revealPasswordFieldBeforeTyping: false
        )
        self.cameraFeed = cameraFeed
    }

    func start() {
        guard monitorTask == nil else { return }
        monitorTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: Self.pollInterval)
                guard let self, !Task.isCancelled else { return }
                await self.tick()
            }
        }
    }

    func stop() {
        monitorTask?.cancel()
        monitorTask = nil
        cameraFeed.stop()
        indicator.hide()
    }

    private var isAllowedToRun: Bool {
        let enabled = UserDefaults.standard.object(forKey: Self.enabledDefaultsKey) as? Bool ?? true
        return enabled
            && agent.currentSettings.agentEnabled
            && agent.startupPolicyState.isReady
            && !agent.isScreenLocked
            && agent.isConsoleSessionActive
    }

    private static func isDialogWindowOnScreen() -> Bool {
        let options: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
        guard let windows = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] else {
            return false
        }
        return windows.contains { window in
            guard let pid = window[kCGWindowOwnerPID as String] as? pid_t else { return false }
            // Executable path, not window owner name: the latter can be localized.
            var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
            guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return false }
            let path = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            return dialogExecutableNames.contains((path as NSString).lastPathComponent)
        }
    }

    private func isPasswordFieldReady() async -> Bool {
        let checker = checker
        let result = await Task.detached(priority: .userInitiated) {
            checker.clearCachedFocus()
            return checker.verifyPasswordFieldFocus(requireEmptyField: true)
        }.value
        if case .notFocused(let reason, let detail) = result {
            // Audit why a visible dialog is not being answered (roles and PIDs only, once per change).
            let summary = "reason=\(reason.rawValue) \(detail)"
            if summary != lastReportedFieldFailure {
                lastReportedFieldFailure = summary
                agent.recordExternalAuditEvent(event: "dialog_field_not_ready", detail: summary)
            }
        }
        return result.isReadyForInjection
    }

    private func resetDialogState() {
        handledCurrentDialog = false
        dialogFirstSeenAt = nil
        currentSheet = nil
        pressedUsePassword = false
        lastReportedFieldFailure = ""
    }

    private func tick() async {
        guard isAllowedToRun else { return }
        let pid = NSWorkspace.shared.frontmostApplication?.processIdentifier
        let frontSheet = await Task.detached(priority: .userInitiated) { SheetProbe.sheet(ofApplication: pid) }.value
        // A sheet stays tracked while it exists, even if another app comes forward meanwhile.
        if let tracked = currentSheet, !tracked.isAlive {
            resetDialogState()
        }
        if currentSheet == nil, let frontSheet {
            resetDialogState()
            currentSheet = frontSheet
        }
        guard currentSheet != nil || Self.isDialogWindowOnScreen() else {
            resetDialogState()
            return
        }
        let seenAt = dialogFirstSeenAt ?? CACurrentMediaTime()
        dialogFirstSeenAt = seenAt
        guard !handledCurrentDialog else { return }
        // Secure fields do not report their length, so any keystroke since the dialog appeared
        // means the user is answering it by hand.
        if checker.hasRecentHardwareKeyDown(since: seenAt) {
            handledCurrentDialog = true
            return
        }
        if !pressedUsePassword, let sheet = currentSheet {
            pressedUsePassword = await Task.detached(priority: .userInitiated) { sheet.pressUsePassword() }.value
            if pressedUsePassword {
                agent.recordExternalAuditEvent(event: "dialog_use_password_pressed", detail: "authentication_sheet")
                return
            }
        }
        guard await isPasswordFieldReady() else { return }
        handledCurrentDialog = true

        indicator.show()
        let match = await authenticate(dialogSeenAt: seenAt)
        indicator.hide()

        guard let match, isAllowedToRun else { return }
        let outcome = await injector.redeemAndInject(
            receipt: match.receipt,
            adjudicator: agent.pipelineRuntime.adjudicator,
            lockUIShownAt: seenAt
        )
        switch outcome {
        case .injected:
            agent.recordExternalAuditEvent(event: "dialog_password_injected", detail: "authorization_dialog")
        case .aborted(let reason):
            agent.recordExternalAuditEvent(event: "dialog_injection_aborted", detail: "reason=\(reason.rawValue)")
        }
    }

    /// Runs up to `maxAttempts` face authentications with the camera kept open, as the lock screen
    /// does. Returns `nil` on failure, timeout, typing, or dialog dismissal.
    private func authenticate(dialogSeenAt: CFTimeInterval) async -> IdentityMatchInfo? {
        let runtime = agent.pipelineRuntime
        let minSpan = agent.currentSettings.unlockDistance.minFaceSpanRatio
        let current = Mutex<AuthenticationSession?>(nil)
        let cameraFailed = Mutex<Bool>(false)
        let approvedCamera = agent.externalCameraApprovalRecord?.matchIdentity
        let feed = cameraFeed
        feed.setRasterizeCGImage(true)
        feed.start(
            approvedExternalCamera: approvedCamera,
            onFrame: { frame in
                guard frame.mediaTimestamp >= dialogSeenAt,
                      let image = frame.image,
                      let session = current.withLock({ $0 }) else { return }
                // Fail closed for an external camera that was never approved.
                if frame.cameraSource == .external {
                    guard let approvedCamera,
                          let identity = frame.cameraIdentity,
                          approvedCamera.matches(identity.matchIdentity) else {
                        cameraFailed.withLock { $0 = true }
                        return
                    }
                }
                feed.setConsumerBusy(true)
                Task.detached(priority: .userInitiated) {
                    _ = await session.submitLiveFrame(
                        image,
                        timestamp: frame.mediaTimestamp,
                        cameraSource: frame.cameraSource
                    )
                    feed.setConsumerBusy(false)
                }
            },
            onCameraSelected: { _ in },
            onError: { _ in cameraFailed.withLock { $0 = true } }
        )
        defer { feed.stop() }

        for attempt in 1...Self.maxAttempts {
            let session: AuthenticationSession
            do {
                session = try await Task.detached(priority: .userInitiated) {
                    try runtime.makeAuthenticationSession(minFaceSpanRatio: minSpan, enableApproachSettleFrame: true)
                }.value
            } catch {
                agent.recordExternalAuditEvent(event: "dialog_auth_unavailable", detail: "session_create_failed")
                return nil
            }

            let verdict = Mutex<IdentityMatchingResult?>(nil)
            let started = await session.start(operationID: UUID()) { result in
                switch result {
                case .success, .failure, .precheckFailure:
                    verdict.withLock { $0 = result }
                case .progress:
                    break
                }
            }
            guard started else { return nil }
            current.withLock { $0 = session }

            let deadline = CACurrentMediaTime() + Self.verificationWindowSeconds
            while verdict.withLock({ $0 }) == nil,
                  !cameraFailed.withLock({ $0 }),
                  CACurrentMediaTime() < deadline,
                  isStillAnswerable(dialogSeenAt: dialogSeenAt) {
                try? await Task.sleep(for: .milliseconds(50))
            }
            current.withLock { $0 = nil }

            switch verdict.withLock({ $0 }) {
            case .success(let match):
                return match
            case .failure:
                agent.recordExternalAuditEvent(event: "dialog_auth_failed", detail: "face_not_accepted attempt=\(attempt)")
                guard isStillAnswerable(dialogSeenAt: dialogSeenAt) else { return nil }
            default:
                await session.cancel()
                return nil
            }
        }
        return nil
    }

    private func isStillAnswerable(dialogSeenAt: CFTimeInterval) -> Bool {
        !checker.hasRecentHardwareKeyDown(since: dialogSeenAt)
            && ((currentSheet?.isAlive ?? false) || Self.isDialogWindowOnScreen())
            && isAllowedToRun
            && !Task.isCancelled
    }
}

/// Click-through white frame around the screen edges while the camera is verifying: it lights the
/// face in a dim room, which the liveness check needs. Never takes keyboard focus.
@MainActor
private final class AuthorizationDialogIndicator {
    private static let frameWidth: CGFloat = 90
    private var panel: NSPanel?

    func show() {
        guard panel == nil, let screen = NSScreen.main else { return }
        let size = screen.frame.size
        let light = NSView(frame: NSRect(origin: .zero, size: size))
        light.wantsLayer = true
        light.layer?.borderColor = NSColor.white.cgColor
        light.layer?.borderWidth = Self.frameWidth

        let panel = NSPanel(
            contentRect: screen.frame,
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        panel.contentView = light
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = false
        panel.level = .statusBar
        panel.ignoresMouseEvents = true
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.orderFrontRegardless()
        self.panel = panel
    }

    func hide() {
        panel?.close()
        panel = nil
    }
}

/// Accessibility inspection of the sheet attached to an application's focused window.
private nonisolated enum SheetProbe {
    /// Localized titles of the button that swaps Touch ID for a password field.
    private static let usePasswordTitles: Set<String> = ["Use Password…", "Usa password…"]

    struct Sheet: @unchecked Sendable {
        let element: AXUIElement
        let ownerPID: pid_t

        var isAlive: Bool {
            var value: CFTypeRef?
            return AXUIElementCopyAttributeValue(element, kAXRoleAttribute as CFString, &value) != .invalidUIElement
        }

        /// Presses "Use Password…" only on a sheet of an Apple-signed application.
        func pressUsePassword() -> Bool {
            var requirement: SecRequirement?
            guard SecRequirementCreateWithString("anchor apple" as CFString, [], &requirement) == errSecSuccess,
                  SystemPasswordFocusChecker.process(ownerPID, satisfies: requirement),
                  let button = SheetProbe.findButton(in: element, depth: 0) else {
                return false
            }
            return AXUIElementPerformAction(button, kAXPressAction as CFString) == .success
        }
    }

    static func sheet(ofApplication pid: pid_t?) -> Sheet? {
        guard let pid else { return nil }
        let app = AXUIElementCreateApplication(pid)
        AXUIElementSetMessagingTimeout(app, 0.25)
        guard let value = attribute(app, kAXFocusedWindowAttribute),
              CFGetTypeID(value) == AXUIElementGetTypeID() else {
            return nil
        }
        let window = unsafeDowncast(value, to: AXUIElement.self)
        // The focused window is either the sheet itself or the window carrying it.
        if attribute(window, kAXRoleAttribute) as? String == kAXSheetRole as String {
            return Sheet(element: window, ownerPID: pid)
        }
        return children(window)
            .first { attribute($0, kAXRoleAttribute) as? String == kAXSheetRole as String }
            .map { Sheet(element: $0, ownerPID: pid) }
    }

    private static func findButton(in element: AXUIElement, depth: Int) -> AXUIElement? {
        if attribute(element, kAXRoleAttribute) as? String == kAXButtonRole as String {
            let labels = [kAXTitleAttribute, kAXDescriptionAttribute].compactMap { attribute(element, $0) as? String }
            return labels.contains(where: usePasswordTitles.contains) ? element : nil
        }
        guard depth < 4 else { return nil }
        for child in children(element) {
            if let match = findButton(in: child, depth: depth + 1) { return match }
        }
        return nil
    }

    private static func attribute(_ element: AXUIElement, _ name: String) -> CFTypeRef? {
        var value: CFTypeRef?
        return AXUIElementCopyAttributeValue(element, name as CFString, &value) == .success ? value : nil
    }

    private static func children(_ element: AXUIElement) -> [AXUIElement] {
        attribute(element, kAXChildrenAttribute) as? [AXUIElement] ?? []
    }
}
