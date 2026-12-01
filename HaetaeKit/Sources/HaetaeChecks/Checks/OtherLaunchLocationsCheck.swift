import CryptoKit
import Foundation
import HaetaeShared

/// 검사 ② 그 밖의 자동 실행 위치(WO-16 3단계, 3-5 ②, Q45·Q88·Q89). LoginHook·LogoutHook, `at` 예약 작업, StartupItems, `/etc/rc.*`,
/// 플러그인 폴더(Spotlight·QuickLook·Screen Savers·Audio HAL·PreferencePanes·DirectoryServices), `~/.ssh/rc`·`/etc/ssh/sshrc`,
/// Terminal 시작 명령. 수집(`collect`)과 판정(`evaluate` — 순수 함수)을 나눈다(WO-15와 같다).
///
/// 판정: 내용 규칙(LoginHook, StartupItems 항목, 낯선 `rc.*`, 숨김·임시 경로를 실행하는 Terminal 명령)은 있는 동안 계속 보인다(Q51).
/// 변화 감지(새 예약 작업·플러그인, `rc`·ssh rc·Terminal 명령이 생기거나 바뀜)는 알림이 한 번 가면 기준값에 넣는다(Q89 1번).
/// 처음 실행에 이미 있던 예약 작업·ssh rc·Terminal 명령은 낮음으로 보인다(알리지 않음).
public struct OtherLaunchLocationsCheck: SecurityCheck {
    public let id = "persistence.other-locations"
    public let timeout: Duration = .seconds(15)
    public let needsBaseline = true
    public let baselineVersion = 1

    public init() {}

    public func run(_ ctx: CheckContext) async throws -> CheckResult {
        let baseline: Baseline? = try ctx.baseline.map { try JSONWire.decode($0, maxBytes: Self.maxBaselineBytes) }
        let collected = try await Self.collect(ctx)
        let (findings, next) = Self.evaluate(collected, baseline: baseline, rules: LaunchItemsCheck.Rules(patterns: ctx.patterns), checkID: id, now: Date())
        // 못 본 위치의 기준값은 옛 값 그대로 옮긴다 — `partial`이어도 합친 기준값을 저장한다(WO-15).
        return CheckResult(findings: findings, newBaseline: try JSONWire.encode(next), partial: !collected.unseen.isEmpty, baselineKeepsUnseen: true)
    }

    static let loginWindowPlist = "/Library/Preferences/com.apple.loginwindow.plist"
    /// `sudo defaults write com.apple.loginwindow LoginHook …`이 쓰는 곳. root만 읽는다 — 훅 두 값만 꺼낸다(Q93 1번).
    static let rootLoginWindowPlist = "/private/var/root/Library/Preferences/com.apple.loginwindow.plist"
    static let atJobs = "/private/var/at/jobs"
    static let startupItems = "/Library/StartupItems"
    static let rcFolder = "/private/etc"
    /// macOS가 기본으로 두는 `rc` 파일. 이 밖의 `rc.*`는 낯선 것이다.
    static let defaultRCFiles: Set<String> = ["rc.common", "rc.netboot"]
    static let pluginFolders = ["/Library/Spotlight", "/Library/QuickLook", "/Library/Screen Savers", "/Library/Audio/Plug-Ins/HAL",
                                "/Library/PreferencePanes", "/Library/DirectoryServices/PlugIns"]
    /// 같은 사용자가 바로 쓸 수 있는 플러그인 폴더(홈 기준, 3단계 설계 리뷰 M1). 사용자 HAL·DirectoryServices는 시스템이 올리지 않는다.
    static let userPluginFolders = ["Library/Spotlight", "Library/QuickLook", "Library/Screen Savers", "Library/PreferencePanes"]
    static let systemSSHRC = "/private/etc/ssh/sshrc"
    static let userSSHRC = ".ssh/rc"
    static let terminalPlist = "Library/Preferences/com.apple.Terminal.plist"
    static let maxEntries = 500
    /// `at` 폴더는 모든 사용자의 작업이 함께 있다 — 상한을 크게 두고, 넘으면 낮음(다른 사용자가 작업을 쏟아내 모든 사용자에게
    /// 경보가 뜨지 않게, 3단계 보안 리뷰 L).
    static let maxAtEntries = 5000
    static let maxFileBytes = 1_000_000
    static let maxBaselineBytes = 1_000_000
}

// MARK: - 값

extension OtherLaunchLocationsCheck {
    /// 위치 종류. rawValue가 기준값 키·지문 subject의 앞부분이다 — 바꾸지 않는다(D18).
    enum Source: String, CaseIterable, Sendable {
        case loginHook, atJob, startupItem, rcFile, plugin, userPlugin, sshRC, terminalCommand, terminalShell
    }

    /// 위치를 사람이 바꿔 둔 모양(링크·FIFO·주인 다름·해석 실패). 그 위치는 본 것으로 두되 옛 기준값은 지우지 않는다 — 못 본 것으로
    /// 두면 Finding 없이 넘어가고 검사가 늘 partial이 되어 다른 해결 판정까지 막힌다(3단계 보안 리뷰 M).
    struct Oddity: Equatable, Sendable {
        var source: Source
        var path: String
        var title: String
        var problem: String
        var level: RiskLevel
    }

    /// 본 항목 하나.
    struct Entry: Equatable, Sendable {
        var source: Source
        /// 위치 안에서의 이름(파일 이름, 프로필 이름, `system`/`user` 등).
        var name: String
        /// 내용을 대표하는 값(sha256, 명령, 크기·시각 등) — 바뀌면 "바뀜"이다.
        var value: String
        /// 증거에 보일 한 줄(경로·명령).
        var detail: String

        var key: String { "\(source.rawValue)\u{0}\(name)" }
    }

    struct Collected: Equatable, Sendable {
        var entries: [Entry] = []
        /// 끝까지 본 위치. 못 본 위치(사용자를 모름, 읽기 실패)의 기준값은 그대로 둔다.
        var seen: Set<Source> = []
        var unseen: Set<Source> = []
        var oddities: [Oddity] = []
        /// 본 것으로 두되 옛 기준값은 지우지 않는 위치(이상한 모양이 있었다).
        var held: Set<Source> = []
        /// 상한에 걸린 위치 → 이유.
        var overflow: [String: String] = [:]
    }

    /// 기준값(D7): 항목 키 → 값. 내용 규칙에 걸린 항목은 넣지 않는다(Q51). `sources`는 끝까지 본 적 있는 위치 — 처음 보는 위치(사용자를
    /// 몰랐던 뒤 처음 보는 사용자 위치 등)의 기존 항목을 "새 항목"으로 몰아 알리지 않게.
    struct Baseline: Codable, Equatable, Sendable {
        /// 받아들이기를 기다리는 변화 — 처음 본 시각과 그때의 값(Q91 1번, `LaunchItemsCheck.acceptChangeAfter`).
        struct Pending: Codable, Equatable, Sendable {
            var since: Date
            var value: String
        }

        var entries: [String: String] = [:]
        var sources: Set<String> = []
        var pending: [String: Pending] = [:]
        /// 본 위치에서 사라진 항목 → 시각(7일, launch-items와 같다). 다시 생기면 높음·받아들이지 않음(Q91 1번, Q93 재리뷰 보안 L).
        var removed: [String: Date] = [:]
        /// 지웠다 다시 생긴 항목 → 사라졌던 시각. 있는 동안 계속 "다시 생김"이다.
        var reappeared: [String: Date] = [:]
    }
}

// MARK: - 판정

extension OtherLaunchLocationsCheck {
    static func evaluate(_ collected: Collected, baseline: Baseline?, rules: LaunchItemsCheck.Rules, checkID: String, now: Date) -> (findings: [Finding], baseline: Baseline) {
        var findings: [Finding] = []
        var next = baseline ?? Baseline()

        func add(_ entry: Entry, _ level: RiskLevel, _ title: String, _ reason: String, contentHash: String) {
            findings.append(Finding(
                checkID: checkID, title: title, evidence: "\(entry.detail)\n\(reason)", ruleLevel: level,
                fingerprint: Fingerprint.make(checkID: checkID, subject: entry.key, contentHash: contentHash), observedAt: now
            ))
        }

        for entry in collected.entries {
            let name = LaunchItemsCheck.oneLine(entry.name)
            // 내용 규칙 — 있는 동안 계속(Q51), 기준값에 넣지 않는다.
            if let content = contentRule(entry, rules: rules) {
                add(entry, content.level, content.title, content.reason, contentHash: entry.value)
                next.entries[entry.key] = nil
                next.pending[entry.key] = nil
                continue
            }
            // 지웠던 항목이 다시 생김 — 받아들이지 않는다(지울 때까지, Q91 1번).
            let removedAt = baseline?.reappeared[entry.key]
                ?? baseline?.removed[entry.key].flatMap { now.timeIntervalSince($0) <= LaunchItemsCheck.removedMemory ? $0 : nil }
            next.removed[entry.key] = nil
            if baseline?.entries[entry.key] == nil, let removedAt {
                next.reappeared[entry.key] = removedAt
                next.pending[entry.key] = nil
                add(entry, .high, "지웠던 자동 실행 항목이 다시 생김: \(name)",
                    "\(removedAt.formatted(.iso8601))에 사라졌던 항목이 다시 나타났습니다 — 지워도 다시 쓰는 악성코드일 수 있습니다.", contentHash: "back:\(entry.value)")
                continue
            }
            // 변화 감지 — 같은 값으로 24시간 보인 뒤 기준값에 넣는다(Q89·Q91 1번). 알림이 꺼져 있거나 자리를 비워도 패널에서 볼 수 있게.
            let old = baseline?.entries[entry.key]
            let firstSight = baseline?.sources.contains(entry.source.rawValue) != true
            let change: (title: String, reason: String)? = firstSight ? nil
                : old == nil ? (entry.source.newTitle(name), "이전 검사에 없던 항목입니다.")
                : old != entry.value ? (entry.source.changedTitle(name), "이전 검사와 내용이 다릅니다.") : nil
            if let change {
                let pending = baseline?.pending[entry.key]
                if let pending, pending.value == entry.value, now.timeIntervalSince(pending.since) >= LaunchItemsCheck.acceptChangeAfter {
                    next.entries[entry.key] = entry.value
                    next.pending[entry.key] = nil
                } else {
                    if pending?.value != entry.value { next.pending[entry.key] = Baseline.Pending(since: now, value: entry.value) }
                    add(entry, entry.source.changeLevel, change.title, change.reason, contentHash: entry.value)
                    continue
                }
            } else {
                next.entries[entry.key] = entry.value
                next.pending[entry.key] = nil
            }
            if entry.source.lowOnFirstSight {
                // 이미 있던(또는 받아들인) 예약 작업·ssh rc·Terminal 명령은 있는 동안 낮음으로 보인다. "새·바뀜"과 지문을 달리 둬 받아들인
                // 알림은 해결로 가고 이것은 남는다.
                add(entry, .low, entry.source.presentTitle(name), "있는 동안 보입니다(알리지 않음).", contentHash: "present:\(entry.value)")
            }
        }

        for oddity in collected.oddities {
            findings.append(Finding(
                checkID: checkID, title: oddity.title, evidence: "\(LaunchItemsCheck.oneLine(oddity.path))\n\(oddity.problem)", ruleLevel: oddity.level,
                fingerprint: Fingerprint.make(checkID: checkID, subject: "odd:\(oddity.source.rawValue)\u{0}\(oddity.path)", contentHash: oddity.problem), observedAt: now
            ))
        }

        for (place, reason) in collected.overflow.sorted(by: { $0.key < $1.key }) {
            findings.append(Finding(
                checkID: checkID, title: "자동 실행 위치에 항목이 너무 많아 일부만 봄", evidence: "\(LaunchItemsCheck.oneLine(place)): \(reason).",
                ruleLevel: place == atJobs ? .low : .high,
                fingerprint: Fingerprint.make(checkID: checkID, subject: "overflow:\(place)", contentHash: ""), observedAt: now
            ))
        }

        next.sources.formUnion(collected.seen.map(\.rawValue))
        // 본 위치에서 사라진 항목은 기준값에서 뺀다. 못 본 위치와 이상한 모양이 있던 위치는 그대로.
        let present = Set(collected.entries.map(\.key))
        for key in Set(next.entries.keys).union(next.pending.keys).union(next.reappeared.keys) where !present.contains(key) {
            guard let source = key.split(separator: "\u{0}", maxSplits: 1).first.flatMap({ Source(rawValue: String($0)) }),
                  collected.seen.contains(source), !collected.held.contains(source) else { continue }
            next.entries[key] = nil
            next.pending[key] = nil
            next.reappeared[key] = nil
            next.removed[key] = now
        }
        next.removed = next.removed.filter { now.timeIntervalSince($0.value) <= LaunchItemsCheck.removedMemory }
        if next.removed.count > LaunchItemsCheck.maxRemoved {
            for (key, _) in next.removed.sorted(by: { $0.value < $1.value }).prefix(next.removed.count - LaunchItemsCheck.maxRemoved) { next.removed[key] = nil }
        }
        return (findings, next)
    }

    /// 내용 규칙: LoginHook·LogoutHook(오래된 방식이라 정상 소프트웨어가 거의 안 쓴다), StartupItems 항목(같은 이유), 낯선 `rc.*`,
    /// 숨김·임시 경로를 실행하는 Terminal 시작 명령.
    static func contentRule(_ entry: Entry, rules: LaunchItemsCheck.Rules) -> (level: RiskLevel, title: String, reason: String)? {
        let name = LaunchItemsCheck.oneLine(entry.name)
        switch entry.source {
        case .loginHook:
            return (.high, "로그인 훅이 설정됨: \(name)", "로그인·로그아웃할 때 root로 실행되는 오래된 방식입니다 — 정상 소프트웨어는 거의 쓰지 않습니다.")
        case .startupItem:
            return (.medium, "StartupItems 항목: \(name)", "부팅할 때 실행되는 오래된 방식입니다.")
        case .rcFile where !defaultRCFiles.contains(entry.name):
            return (.high, "낯선 rc 시작 파일: \(name)", "macOS 기본이 아닌 rc 파일입니다 — 부팅할 때 실행될 수 있습니다.")
        case .terminalCommand, .terminalShell:
            let tokens = LaunchItemsCheck.pathTokens(entry.value)
            if let risky = tokens.first(where: { LaunchItemsCheck.isRiskyPath($0, rules: rules) }) {
                let what = entry.source == .terminalShell ? "Terminal 셸" : "Terminal 시작 명령"
                return (.high, "\(what)이 숨김·임시 경로를 실행: \(name)", "\(LaunchItemsCheck.oneLine(risky))을(를) 실행합니다.")
            }
            return nil
        default:
            return nil
        }
    }
}

extension OtherLaunchLocationsCheck.Source {
    /// 처음부터 있던 것을 낮음으로 보일 위치(예약 작업·ssh rc·Terminal 명령 — 쓰는 사람이 적어 있으면 눈에 띄게).
    var lowOnFirstSight: Bool {
        switch self {
        case .atJob, .sshRC, .terminalCommand: true
        // 사용자 지정 셸(fish 등)은 흔해서 있는 것만으로는 보이지 않는다.
        case .loginHook, .startupItem, .rcFile, .plugin, .userPlugin, .terminalShell: false
        }
    }

    /// 생기거나 바뀌면. `rc` 파일이 바뀌는 것은 높음.
    var changeLevel: RiskLevel {
        self == .rcFile ? .high : .medium
    }

    func presentTitle(_ name: String) -> String {
        switch self {
        case .atJob: "at 예약 작업이 있음: \(name)"
        case .sshRC: "SSH 로그인 때 실행되는 rc 파일이 있음: \(name)"
        case .terminalCommand: "Terminal 시작 명령이 있음: \(name)"
        default: "자동 실행 항목이 있음: \(name)"
        }
    }

    func newTitle(_ name: String) -> String {
        switch self {
        case .atJob: "새 at 예약 작업: \(name)"
        case .plugin: "새 플러그인: \(name)"
        case .userPlugin: "새 사용자 플러그인: \(name)"
        case .terminalShell: "새 Terminal 셸: \(name)"
        case .rcFile: "새 rc 시작 파일: \(name)"
        case .sshRC: "새 SSH 로그인 rc 파일: \(name)"
        case .terminalCommand: "새 Terminal 시작 명령: \(name)"
        default: "새 자동 실행 항목: \(name)"
        }
    }

    func changedTitle(_ name: String) -> String {
        switch self {
        case .rcFile: "rc 시작 파일이 바뀜: \(name)"
        case .sshRC: "SSH 로그인 rc 파일이 바뀜: \(name)"
        case .terminalCommand: "Terminal 시작 명령이 바뀜: \(name)"
        case .terminalShell: "Terminal 셸이 바뀜: \(name)"
        default: "자동 실행 항목이 바뀜: \(name)"
        }
    }
}

// MARK: - 수집

extension OtherLaunchLocationsCheck {
    static func collect(_ ctx: CheckContext) async throws -> Collected {
        var collected = Collected()

        // LoginHook·LogoutHook — 시스템 설정 파일과 root 홈 설정(`sudo defaults write`가 쓰는 곳). root 홈 것은 root만 읽어(D25 예외,
        // Q93 1번) 두 값만 꺼내고 나머지는 버린다.
        try await collect(.loginHook, into: &collected) { _ in
            var entries: [Entry] = []
            for (path, suffix) in [(loginWindowPlist, ""), (rootLoginWindowPlist, " (root 홈)")] {
                let data: Data
                do {
                    data = path == rootLoginWindowPlist
                        ? try await ctx.reader.readRootOnly(path: path, maxBytes: maxFileBytes)
                        : try await ctx.reader.read(path: path, asUser: .root, maxBytes: maxFileBytes)
                } catch SafeFileError.system(ENOENT) {
                    continue
                }
                let value = try await ctx.parser.parse(data, as: .plist)
                for key in ["LoginHook", "LogoutHook"] {
                    guard let hook = value[key]?.string, !hook.isEmpty else { continue }
                    entries.append(Entry(source: .loginHook, name: key + suffix, value: hook, detail: "\(path) \(key) = \(LaunchItemsCheck.oneLine(hook))"))
                }
            }
            return entries
        }

        // at 예약 작업 — 폴더는 daemon 소유(Q45). 호출 사용자의 작업만 본다 — root 나열은 모든 사용자의 작업을 돌려준다(Q88·D29).
        // 내용은 열지 않는다(작업 파일에 그 사용자의 환경 변수가 통째로 들어 있다, Q88 1번). 이름은 `at`이 정한다(사용자가 못 고른다).
        if let user = ctx.user {
            try await collect(.atJob, into: &collected) { _ in
                try await listOrEmpty(ctx, atJobs, limit: maxAtEntries)
                    .filter { $0.kind == .file && $0.owner == user.uid && !$0.name.hasPrefix(".") }
                    .map { Entry(source: .atJob, name: $0.name, value: "\($0.size):\(Int($0.modified.timeIntervalSince1970))",
                                 detail: "\(atJobs)/\(LaunchItemsCheck.oneLine($0.name)) — \($0.size)바이트, \($0.modified.formatted(.iso8601))") }
            }
        } else {
            collected.unseen.formUnion([.atJob, .userPlugin, .sshRC, .terminalCommand, .terminalShell])
        }

        try await collect(.startupItem, into: &collected) { _ in
            let listing = try await listOrEmpty(ctx, startupItems)
            return listing.map { Entry(source: .startupItem, name: $0.name, value: "\($0.kind)", detail: "\(startupItems)/\(LaunchItemsCheck.oneLine($0.name))") }
        }

        try await collect(.rcFile, into: &collected) { oddities in
            var entries: [Entry] = []
            for entry in try await listOrEmpty(ctx, rcFolder) where entry.name.hasPrefix("rc.") {
                let path = "\(rcFolder)/\(entry.name)"
                guard entry.kind == .file else {
                    oddities.append(Oddity(source: .rcFile, path: path, title: "rc 시작 파일이 일반 파일이 아님: \(LaunchItemsCheck.oneLine(entry.name))",
                                           problem: "\(entry.kind)입니다 — 부팅할 때 실행될 수 있는 이름입니다.", level: .high))
                    continue
                }
                // 읽지 못하면 그 위치를 못 본 것으로 둔다 — 가짜 값을 넣으면 다음에 읽힐 때 거짓 "바뀜"이 뜬다(3단계 설계 리뷰 L2).
                do {
                    let hash = try await ctx.reader.metadata(path: path, maxBytes: maxFileBytes).sha256
                    entries.append(Entry(source: .rcFile, name: entry.name, value: hash, detail: LaunchItemsCheck.oneLine(path)))
                } catch SafeFileError.system(ENOENT) {
                    continue
                }
            }
            return entries
        }

        // 바뀜은 이름·종류만 본다 — 같은 이름 번들의 내용 바꿔치기는 잡지 못한다(업데이트마다 거짓 알림이 없는 대신, 3단계 설계 리뷰 L1).
        try await collect(.plugin, into: &collected) { _ in
            var entries: [Entry] = []
            for folder in pluginFolders {
                entries += try await pluginEntries(ctx, .plugin, folder: folder, as: .root)
            }
            return entries
        }

        if let user = ctx.user {
            try await collect(.userPlugin, into: &collected) { oddities in
                var entries: [Entry] = []
                for folder in userPluginFolders {
                    let path = (user.home as NSString).appendingPathComponent(folder)
                    do {
                        entries += try await pluginEntries(ctx, .userPlugin, folder: path, as: user)
                    } catch let error where tamperedShape(error) != nil {
                        oddities.append(Oddity(source: .userPlugin, path: path, title: "사용자 플러그인 폴더를 확인할 수 없음",
                                               problem: tamperedShape(error) ?? "", level: .high))
                    }
                }
                return entries
            }

            try await collect(.sshRC, into: &collected) { oddities in
                var entries: [Entry] = []
                do {
                    let meta = try await ctx.reader.metadata(path: systemSSHRC, maxBytes: maxFileBytes)
                    entries.append(Entry(source: .sshRC, name: "system", value: meta.sha256, detail: systemSSHRC))
                } catch SafeFileError.system(ENOENT) {
                } catch let error where tamperedShape(error) != nil {
                    oddities.append(Oddity(source: .sshRC, path: systemSSHRC, title: "SSH 로그인 rc 파일을 확인할 수 없음: system", problem: tamperedShape(error) ?? "", level: .high))
                }
                let userRC = (user.home as NSString).appendingPathComponent(userSSHRC)
                do {
                    if let data = try await readOrNil(ctx, userRC, as: user) {
                        entries.append(Entry(source: .sshRC, name: "user", value: lowercaseHex(SHA256.hash(data: data)), detail: LaunchItemsCheck.oneLine(userRC)))
                    }
                } catch let error where tamperedShape(error) != nil {
                    // sshd는 링크를 따라가 실행한다.
                    oddities.append(Oddity(source: .sshRC, path: userRC, title: "SSH 로그인 rc 파일을 확인할 수 없음: user", problem: tamperedShape(error) ?? "", level: .high))
                }
                return entries
            }

            // 프로필의 "실행 명령"(`CommandString`)과 "셸"(`Shell` — 3단계 두 리뷰 L)을 본다.
            let terminal = (user.home as NSString).appendingPathComponent(terminalPlist)
            var profiles: [String: ParsedValue] = [:]
            try await collect(.terminalCommand, into: &collected) { oddities in
                do {
                    profiles = try await plist(ctx, terminal, as: user)?["Window Settings"]?.object ?? [:]
                } catch let error where tamperedShape(error) != nil {
                    // 링크 뒤에 숨긴 숨김 경로 명령이 중간에 그치지 않게 ssh rc와 같이 높음(Q93 재리뷰 보안 의견).
                    oddities.append(Oddity(source: .terminalCommand, path: terminal, title: "Terminal 설정을 확인할 수 없음",
                                           problem: tamperedShape(error) ?? "", level: .high))
                }
                return terminalEntries(profiles, key: "CommandString", source: .terminalCommand)
            }
            if collected.seen.contains(.terminalCommand) {
                collected.entries += terminalEntries(profiles, key: "Shell", source: .terminalShell)
                collected.seen.insert(.terminalShell)
                if collected.held.contains(.terminalCommand) { collected.held.insert(.terminalShell) }
            } else {
                collected.unseen.insert(.terminalShell)
            }
        }
        return collected
    }

    private static func pluginEntries(_ ctx: CheckContext, _ source: Source, folder: String, as user: UserRecord) async throws -> [Entry] {
        // Finder가 만드는 파일은 플러그인이 아니다.
        try await listOrEmpty(ctx, folder, as: user)
            .filter { $0.name != ".DS_Store" && !$0.name.hasPrefix("._") }
            .map { Entry(source: source, name: "\(folder)/\($0.name)", value: "\($0.kind)", detail: LaunchItemsCheck.oneLine("\(folder)/\($0.name)")) }
    }

    private static func terminalEntries(_ profiles: [String: ParsedValue], key: String, source: Source) -> [Entry] {
        profiles.compactMap { profile, settings in
            guard let command = settings[key]?.string, !command.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
            let what = source == .terminalShell ? "셸" : "실행 명령"
            return Entry(source: source, name: profile, value: command,
                         detail: "Terminal 프로필 \(LaunchItemsCheck.oneLine(profile)) \(what): \(LaunchItemsCheck.oneLine(command))")
        }
    }

    /// 사람이 바꿔 둔 모양이면 그 설명(링크·FIFO·주인 다름·너무 큼·해석 실패). 권한·`EAGAIN` 같은 실패는 nil — 못 본 위치로 둔다.
    static func tamperedShape(_ error: any Error) -> String? {
        switch error {
        case SafeFileError.symlink: "링크입니다."
        case SafeFileError.notRegularFile: "일반 파일이 아닙니다(FIFO·폴더 등)."
        case SafeFileError.ownerMismatch: "주인이 맞지 않습니다."
        case SafeFileError.tooLarge: "너무 큽니다."
        // 사용자 위치는 그 사용자 권한으로 읽는다 — 자기 파일을 `chmod 000`으로 막아 검사를 늘 partial로 만들지 못하게(Q93 재리뷰 보안 L).
        case SafeFileError.system(EACCES): "그 사용자도 읽을 수 없게 권한이 바뀌어 있습니다."
        case IsolatedParserError.unavailable: nil
        case is IsolatedParserError: "해석할 수 없습니다."
        default: nil
        }
    }

    /// 목록이 상한에 걸렸다 — 그 위치는 끝까지 본 것이 아니다.
    private struct TruncatedListing: Error {
        let folder: String
        let limit: Int
    }

    /// 위치 하나를 모은다. 실패하거나 목록이 잘리면 그 위치는 못 본 것으로 두고(기준값 유지·partial) 다른 위치는 계속 본다.
    /// 해석 서비스 `unavailable`과 취소는 위로 올린다(8장 — 검사 실패 1건).
    private static func collect(_ source: Source, into collected: inout Collected, _ body: (inout [Oddity]) async throws -> [Entry]) async throws {
        var oddities: [Oddity] = []
        do {
            collected.entries += try await body(&oddities)
            collected.oddities += oddities
            if !oddities.isEmpty { collected.held.insert(source) }
            collected.seen.insert(source)
        } catch let truncated as TruncatedListing {
            collected.overflow[truncated.folder] = "\(truncated.limit)개를 넘습니다"
            collected.unseen.insert(source)
        } catch IsolatedParserError.unavailable {
            throw IsolatedParserError.unavailable
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            collected.unseen.insert(source)
        }
    }

    /// 나열한다. 없는 폴더는 빈 목록, 잘리면 `TruncatedListing`.
    private static func listOrEmpty(_ ctx: CheckContext, _ folder: String, as user: UserRecord = .root, limit: Int = maxEntries) async throws -> [DirectoryEntry] {
        do {
            let listing = try await ctx.reader.list(directory: folder, asUser: user, maxEntries: limit)
            guard !listing.truncated else { throw TruncatedListing(folder: folder, limit: limit) }
            return listing.entries
        } catch SafeFileError.system(ENOENT) {
            return []
        }
    }

    private static func readOrNil(_ ctx: CheckContext, _ path: String, as user: UserRecord) async throws -> Data? {
        do {
            return try await ctx.reader.read(path: path, asUser: user, maxBytes: maxFileBytes)
        } catch SafeFileError.system(ENOENT) {
            return nil
        }
    }

    /// plist를 읽어 해석 서비스로 푼다. 없으면 nil. 해석 서비스를 쓸 수 없으면 던진다(8장 — 검사 실패 1건).
    private static func plist(_ ctx: CheckContext, _ path: String, as user: UserRecord) async throws -> ParsedValue? {
        guard let data = try await readOrNil(ctx, path, as: user) else { return nil }
        return try await ctx.parser.parse(data, as: .plist)
    }
}
