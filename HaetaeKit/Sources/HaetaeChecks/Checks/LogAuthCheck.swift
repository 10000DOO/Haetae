import Foundation
import HaetaeShared

/// 검사 ① 시스템 로그 — 인증(WO-17, 3-5 ①, Q95~Q99). `log show`로 마지막 성공 시각부터 읽는다(D6, T14 — 첫 실행은 15분, 최대 24시간):
/// - 관리자 권한 부여(authd `system.privilege.admin`): osascript·Script Editor·숨김·임시·공유 폴더가 받으면 높음, 다운로드한 앱(Gatekeeper
///   `AppTranslocation` 임시 위치)이 받으면 중간(Q95), 사용자 폴더의 앱이 받으면 낮음(Q100).
/// - 비밀번호 틀림(sudo·잠금 화면·원격 로그인): 밀어 가는 한 시간 창에 패턴 팩 기준(기본 5번) 이상이면 중간.
///
/// 로그 사건은 한 번 읽으면 다음 검사 구간에 없으니, 읽은 사건을 기준값에 24시간 기억해 그동안 패널에 남긴다(Q91과 같은 취지 — 알림을
/// 못 본 사용자도 볼 수 있게). 여기 기준값은 "정상 목록"이 아니라 사건 기억이라 중간 이상도 넣는다(Q51은 정상으로 굳히지 않기 위한 것).
/// 로그는 아무 프로세스나 남길 수 있어(T15) predicate에 실제 실행 파일 경로를 넣고 줄마다 다시 본다 — 이름만 같은 가짜 프로세스가 줄을
/// 쏟아 출력 상한을 채우지 못하게. JSON은 Apple의 `log`가 만든 것이고 필요한 칸만 읽는다(사용자 파일이 아니라 해석 서비스를 쓰지
/// 않는다 — 공격자는 메시지 글만 고를 수 있다).
public struct LogAuthCheck: SecurityCheck {
    public let id = "log.auth"
    public let timeout: Duration = .seconds(20)
    public let needsBaseline = true
    public let baselineVersion = 1

    public init() {}

    public func run(_ ctx: CheckContext) async throws -> CheckResult {
        let now = Date()
        // 기준값을 못 읽으면 빈 기억으로 시작한다 — throw하면 같은 파일 때문에 검사가 영영 실패한다(설계 리뷰 L5). 이번 실행은 partial.
        let decoded: Baseline? = ctx.baseline.flatMap { try? JSONWire.decode($0, maxBytes: Self.maxBaselineBytes) }
        let rules = Rules(patterns: ctx.patterns)
        let collected = await Self.collect(ctx, from: Self.windowStart(since: ctx.since, now: now), rules: rules)
        let (findings, next) = Self.evaluate(collected, baseline: decoded, rules: rules, caller: ctx.user, checkID: id, now: now)
        let unreadable = ctx.baseline != nil && decoded == nil
        // 못 읽은 종류의 옛 사건은 그대로 옮긴다 — `partial`이어도 합친 기준값을 저장한다(WO-15).
        return CheckResult(findings: findings, newBaseline: try JSONWire.encode(next), partial: !collected.unseen.isEmpty || unreadable, baselineKeepsUnseen: true)
    }

    /// 읽은 사건을 기억하는 시간(Q91과 같은 24시간). 이보다 오래 검사하지 못했으면 이만큼만 읽는다.
    static let memory: TimeInterval = 24 * 3_600
    static let firstRunWindow: TimeInterval = 15 * 60
    /// 관리자 권한 사건과 비밀번호 틀림은 따로 센다 — 틀림을 쏟아 관리자 권한 기록을 밀어내지 못하게(보안 리뷰 M3).
    static let maxAdminEvents = 500
    /// 종류마다 — 다른 종류를 쏟아 첫 탐지를 밀어내지 못하게(보안 재리뷰 의견).
    static let maxFailureEvents = 1_000
    static let maxFieldChars = 200
    static let maxBaselineBytes = 2_000_000
    static let maxOutputBytes = 20_000_000
    static let queryTimeout: Duration = .seconds(15)
    /// 검사 상한(20초) 안에서 읽는 데 쓸 시간. `CommandRunner`는 명령을 하나씩 돌려(데몬에 하나) 종류마다 차례로 읽는다 — 늦으면 남은
    /// 종류만 못 본 것으로 두고 나머지는 저장한다(설계 리뷰 M2, 24시간 구간 약 15초).
    static let readBudget: Duration = .seconds(17)

    static func windowStart(since: Date?, now: Date) -> Date {
        min(max(since ?? now.addingTimeInterval(-firstRunWindow), now.addingTimeInterval(-memory)), now)
    }
}

// MARK: - 값

extension LogAuthCheck {
    enum Kind: String, Codable, CaseIterable, Sendable {
        case admin, sudo, screenLock, remote
    }

    /// 로그에서 읽은 사건 하나. 공격자가 고를 수 있는 글은 `a`·`b`·`hit`뿐이고 200자로 자른다.
    struct Event: Codable, Hashable, Sendable {
        var kind: Kind
        var at: Date
        /// 로그 시각 원문(소수 초까지). 같은 사건인지는 이것으로 본다 — `Date`는 기준값에 초 단위로 저장돼 다시 읽은 같은 줄과 달라진다
        /// (설계 리뷰 M1).
        var stamp: String
        /// admin: 권한을 받은 프로그램, sudo: 사용자 이름, remote: 원격 주소.
        var a: String
        /// admin: 권한을 요청한 앱, sudo: 터미널, remote: 서비스(sshd·screensharingd).
        var b: String
        /// admin: 메시지 안 경로 조각 중 가장 위험한 것(없으면 빈 글).
        var hit: String
        /// sudo가 적은 틀린 횟수, 그 밖 1.
        var count: Int
        /// admin 줄에서 경로를 찾지 못했다(모양을 바꿔 판정을 피하지 못하게 따로 드러낸다).
        var parsed: Bool

        var identity: String { [kind.rawValue, stamp, a, b, String(count)].joined(separator: "\u{0}") }
    }

    struct Collected: Sendable {
        var events: [Event] = []
        /// 읽지 못한 종류(명령 실패·시간). 그 종류의 기억은 그대로 두고 partial.
        var unseen: Set<Kind> = []
        /// 출력 상한에 걸린 종류 — 따로 드러낸다(일부러 쏟아낸 것일 수 있다).
        var overflow: Set<Kind> = []
    }

    /// 비밀번호 틀림 알림 하나. 사건이 만료·상한으로 빠져도 지문이 바뀌지 않게 따로 기억한다 — 바뀌면 같은 대입을 검사마다 다시
    /// 알린다(두 리뷰 재리뷰 M·L-b).
    struct Alert: Codable, Equatable, Sendable {
        var kind: Kind
        /// 기준을 처음 넘은 사건의 로그 시각 원문 — 지문.
        var key: String
        var firstAt: Date
        /// 기준 이상이 이어진 마지막 사건 시각. 한 시간 넘게 기준 아래면 그 알림은 끝나고, 다시 넘으면 새 알림이다.
        var lastAt: Date
        /// 한 시간 창의 가장 많은 횟수.
        var most: Int
    }

    struct Baseline: Codable, Equatable, Sendable {
        var admin: [Event] = []
        var failures: [Event] = []
        var alerts: [Alert] = []
    }

    /// 패턴 팩(D23). 기본값은 여기 한 곳 — 팩은 목록에 더하기만 하고, 기준 횟수는 2~50 안에서만 바꾼다.
    struct Rules: Equatable, Sendable {
        var failureThreshold: Int
        var suspiciousClients: [String]

        static let defaultFailureThreshold = 5
        static let defaultSuspiciousClients = ["osascript", "Script Editor"]

        init(failureThreshold: Int = Self.defaultFailureThreshold, suspiciousClients: [String] = Self.defaultSuspiciousClients) {
            self.failureThreshold = failureThreshold
            self.suspiciousClients = suspiciousClients
        }

        init(patterns: JSONValue) {
            let added = (patterns["suspiciousAdminClients"]?.strings ?? []).filter { !$0.isEmpty && !Self.defaultSuspiciousClients.contains($0) }
            self.init(
                failureThreshold: patterns["authFailureThreshold"]?.number.map { Int(min(max($0, 2), 50)) } ?? Self.defaultFailureThreshold,
                suspiciousClients: Self.defaultSuspiciousClients + added
            )
        }
    }
}

// MARK: - 판정

extension LogAuthCheck {
    static func evaluate(_ collected: Collected, baseline: Baseline?, rules: Rules, caller: UserRecord?, checkID: String, now: Date) -> (findings: [Finding], baseline: Baseline) {
        let cutoff = now.addingTimeInterval(-memory)
        func merge(_ old: [Event], _ new: [Event], limit: Int) -> [Event] {
            var seen = Set<String>()
            let kept = (old + new).filter { $0.at >= cutoff && seen.insert($0.identity).inserted }
            return Array(kept.sorted { $0.at < $1.at }.suffix(limit))
        }
        let admin = merge(baseline?.admin ?? [], collected.events.filter { $0.kind == .admin }, limit: maxAdminEvents)
        let failures = [Kind.sudo, .screenLock, .remote].flatMap { kind in
            merge((baseline?.failures ?? []).filter { $0.kind == kind }, collected.events.filter { $0.kind == kind }, limit: maxFailureEvents)
        }

        var findings: [String: Finding] = [:]
        func add(_ level: RiskLevel, _ title: String, _ evidence: String, subject: String, contentHash: String) {
            let finding = Finding(checkID: checkID, title: title, evidence: evidence, ruleLevel: level,
                                  fingerprint: Fingerprint.make(checkID: checkID, subject: subject, contentHash: contentHash), observedAt: now)
            if let old = findings[finding.fingerprint], old.ruleLevel.rank >= level.rank { return }
            findings[finding.fingerprint] = finding
        }

        for event in admin {
            guard event.parsed else {
                add(.medium, "해석하지 못한 관리자 권한 부여 기록", "authd 기록에서 경로를 찾지 못했습니다(형식이 바뀌었거나 꾸민 기록).\n시각: \(localTime(event.at))",
                    subject: "admin-unparsed", contentHash: hourBucket(event.at))
                continue
            }
            guard let level = classify(event.hit, rules: rules) else { continue }
            let name = appName(event.hit)
            let title = switch (level, isTranslocated(event.hit)) {
            case (.high, _): "수상한 프로그램이 관리자 권한을 받음: \(name)"
            case (_, true): "다운로드한 앱이 관리자 권한을 받음: \(name)"
            default: "사용자 폴더의 앱이 관리자 권한을 받음: \(name)"
            }
            let evidence = """
                권한: system.privilege.admin
                걸린 경로: \(displayPath(event.hit, callerHome: caller?.home))
                받은 프로그램: \(displayPath(event.a, callerHome: caller?.home))
                요청한 앱: \(displayPath(event.b, callerHome: caller?.home))
                시각: \(localTime(event.at))
                """
            // 수준을 지문에 넣는다 — 같은 이름이 같은 시간대에 더 위험한 곳에서 오면 다시 알린다(설계 리뷰 L1).
            add(level, title, evidence, subject: "admin:\(name)", contentHash: "\(hourBucket(event.at)):\(level.rawValue)")
        }

        let alerts = failureAlerts(failures, remembered: baseline?.alerts ?? [], threshold: rules.failureThreshold, cutoff: cutoff)
        for alert in alerts {
            let involved = failures.filter { $0.kind == alert.kind && $0.at >= alert.firstAt.addingTimeInterval(-3_600) && $0.at <= alert.lastAt }
            let details = Array(Set(involved.map { describe($0, caller: caller) }.filter { !$0.isEmpty })).sorted().prefix(5)
            let evidence = ([
                "기간: \(localTime(alert.firstAt)) ~ \(localTime(alert.lastAt))",
                "한 시간에 가장 많이: \(alert.most)번 (기준 \(rules.failureThreshold)번)",
            ] + details).joined(separator: "\n")
            // 규모 단계(기준의 2배·4배·8배…)를 지문에 넣는다 — 열어 둔 알림 뒤에 몰아친 대입도 다시 알리되 알림이 불어나지 않게(보안 재리뷰 L).
            let tier = Int(log2(Double(alert.most) / Double(rules.failureThreshold)).rounded(.down))
            add(.medium, failureTitle(alert.kind), evidence, subject: "authfail:\(alert.kind.rawValue)", contentHash: "\(alert.key):\(tier)")
        }

        for kind in collected.overflow.sorted(by: { $0.rawValue < $1.rawValue }) {
            add(.medium, "인증 로그가 너무 많아 다 읽지 못함", "종류: \(failureTitle(kind))\n출력 상한(\(maxOutputBytes / 1_000_000)MB)을 넘었습니다 — 일부러 쏟아낸 것일 수 있습니다.",
                subject: "overflow:\(kind.rawValue)", contentHash: "")
        }
        return (findings.values.sorted { $0.fingerprint < $1.fingerprint }, Baseline(admin: admin, failures: failures, alerts: alerts))
    }

    /// 비밀번호 틀림 알림. 밀어 가는 한 시간 창의 횟수가 기준 이상이 되면 알림이 시작되고(정시 경계에 나눠 피하지 못하게, 설계 리뷰 L2),
    /// 기준 아래가 한 시간 넘게 이어지면 끝난다(기준 언저리를 오가며 알림을 되풀이하지 못하게). 새로 시작하는 알림이 기억한 알림과
    /// 한 시간 안에 이어지면 그 지문을 그대로 쓴다 — 앞 사건이 만료·상한으로 빠져도 같은 대입을 다시 알리지 않는다. 끝난 알림은
    /// 마지막 사건부터 24시간 보인다.
    static func failureAlerts(_ failures: [Event], remembered: [Alert], threshold: Int, cutoff: Date) -> [Alert] {
        var result: [Alert] = []
        for kind in [Kind.sudo, .screenLock, .remote] {
            let list = failures.filter { $0.kind == kind }
            let prior = remembered.filter { $0.kind == kind }
            var active: Alert?
            var sum = 0, low = 0
            for high in list.indices {
                let event = list[high]
                sum += event.count
                while event.at.timeIntervalSince(list[low].at) >= 3_600 { sum -= list[low].count; low += 1 }
                if sum >= threshold {
                    if var current = active {
                        current.lastAt = event.at
                        current.most = max(current.most, sum)
                        active = current
                    } else if let continued = (result + prior).last(where: {
                        // 늦게 기록된 앞선 사건으로 시작이 조금 앞당겨져도 같은 알림이다(설계 재리뷰 L).
                        $0.kind == kind && $0.lastAt >= event.at.addingTimeInterval(-3_600) && $0.firstAt.addingTimeInterval(-3_600) <= event.at
                    }) {
                        result.removeAll { $0.key == continued.key && $0.kind == kind }
                        active = Alert(kind: kind, key: continued.key, firstAt: min(continued.firstAt, event.at), lastAt: max(event.at, continued.lastAt), most: max(continued.most, sum))
                    } else {
                        active = Alert(kind: kind, key: event.stamp, firstAt: event.at, lastAt: event.at, most: sum)
                    }
                } else if let current = active, event.at.timeIntervalSince(current.lastAt) >= 3_600 {
                    result.append(current)
                    active = nil
                }
            }
            if let active { result.append(active) }
            // 사건이 빠져 이번에 다시 만들지 못한 기억한 알림도 24시간은 남긴다.
            for alert in prior where alert.lastAt >= cutoff && !result.contains(where: { $0.kind == kind && $0.key == alert.key }) {
                result.append(alert)
            }
        }
        return result.sorted { ($0.kind.rawValue, $0.firstAt) < ($1.kind.rawValue, $1.firstAt) }
    }

    /// 관리자 권한과 엮인 경로의 수준. osascript·Script Editor·숨김 경로·임시·공유 폴더는 높음, 다운로드한 앱의 임시 위치(정확한 모양만)는
    /// 중간(Q95), 사용자 폴더의 앱(osacompile로 만든 애플릿 등 — 보안 리뷰 M2)은 낮음(Q100 2번 — 알리지 않고 패널에만).
    static func classify(_ path: String, rules: Rules) -> RiskLevel? {
        guard path.hasPrefix("/") else { return nil }
        let name = (path as NSString).lastPathComponent
        if rules.suspiciousClients.contains(where: { name == $0 || path.contains("/\($0).app/") }) { return .high }
        if LaunchItemsCheck.isHiddenPath(path) { return .high }
        if isTranslocated(path) { return .medium }
        if LaunchItemsCheck.isRiskyPath(path, rules: LaunchItemsCheck.Rules()) { return .high }
        if path.hasPrefix("/Users/") { return .low }
        return nil
    }

    /// Gatekeeper가 다운로드한 앱을 옮겨 실행하는 자리 — 정확한 모양만(`/tmp/AppTranslocation/…`처럼 흉내 내 높음을 중간으로 낮추지
    /// 못하게, 두 리뷰). 같은 사용자는 자기 `$TMPDIR` 안에 이 모양을 만들 수 있다 — 그래도 중간으로 알린다(남는 위험).
    static func isTranslocated(_ path: String) -> Bool {
        path.prefixMatch(of: #/\/private\/var\/folders\/[^\/]+\/[^\/]+\/T\/AppTranslocation\/[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\/d\/[^\/]+\.app(?:\/|$)/#) != nil
    }

    /// 보일 경로. 다른 사용자의 홈·임시 폴더는 가리고 이름만(Q99, D29). 다운로드한 앱의 임시 위치는 앱 경로만(무작위 폴더 이름은 뺀다).
    /// `/Users/Shared`는 누구나 쓰는 위험한 곳이라 가리지 않는다.
    static func displayPath(_ path: String, callerHome: String?) -> String {
        if isTranslocated(path), let range = path.range(of: "/d/") {
            return "(다운로드 앱 임시 위치)/" + path[range.upperBound...]
        }
        let last = (path as NSString).lastPathComponent
        if path.hasPrefix("/Users/"), !path.hasPrefix("/Users/Shared/"), !(callerHome.map { path == $0 || path.hasPrefix($0 + "/") } ?? false) {
            return "(다른 사용자 폴더)/…/\(last)"
        }
        if path.hasPrefix("/private/var/folders/") || path.hasPrefix("/var/folders/") {
            return "(임시 폴더)/…/\(last)"
        }
        return path
    }

    /// 제목·지문에 쓸 이름: 경로 안의 `.app` 이름, 없으면 파일 이름.
    static func appName(_ path: String) -> String {
        path.split(separator: "/").last { $0.hasSuffix(".app") }.map(String.init) ?? (path as NSString).lastPathComponent
    }

    private static func describe(_ event: Event, caller: UserRecord?) -> String {
        switch event.kind {
        case .sudo:
            // 다른 사용자 이름은 보이지 않는다(Q99, D29).
            let who = event.a == caller?.name ? event.a : "다른 사용자"
            return event.b.isEmpty ? "사용자: \(who)" : "사용자: \(who) (터미널 \(event.b))"
        case .remote: return "주소: \(event.a) (\(event.b))"
        case .screenLock, .admin: return ""
        }
    }

    private static func failureTitle(_ kind: Kind) -> String {
        switch kind {
        case .sudo: "sudo 비밀번호를 여러 번 틀림"
        case .screenLock: "잠금 화면 비밀번호를 여러 번 틀림"
        case .remote: "원격 로그인 실패가 많음"
        case .admin: "관리자 권한 부여 기록"
        }
    }

    static func hourBucket(_ date: Date) -> String {
        String(Int(date.timeIntervalSince1970 / 3_600))
    }

    static func localTime(_ date: Date) -> String {
        date.formatted(Date.ISO8601FormatStyle(timeZone: .current))
    }
}

// MARK: - 해석

extension LogAuthCheck {
    static let authdPath = "/System/Library/Frameworks/Security.framework/Versions/A/XPCServices/authd.xpc/Contents/MacOS/authd"
    static let loginwindowPath = "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"
    static let remoteImages = ["/usr/sbin/sshd", "/usr/libexec/sshd-session", "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd"]

    /// 종류마다 predicate와 그 기록을 남길 수 있는 실행 파일(WO-17 실측). 싼 것부터, 가장 느린 잠금 화면(24시간 약 8초)은 마지막.
    /// 프로세스 이름을 먼저 두고 경로를 함께 건다 — 경로만 걸면 24시간 잠금 화면이 11초로 느려진다(이름이 먼저면 8초, 실측).
    static let queries: [(kind: Kind, predicate: String, images: Set<String>)] = [
        (.admin, #"process == "authd" AND processImagePath == "\#(authdPath)" AND subsystem == "com.apple.Authorization" AND category == "authd" AND eventMessage BEGINSWITH "Succeeded authorizing right 'system.privilege.admin'""#,
         [authdPath]),
        (.sudo, #"process == "sudo" AND processImagePath == "/usr/bin/sudo" AND eventMessage CONTAINS "incorrect password attempt""#, ["/usr/bin/sudo"]),
        // 서비스가 꺼진 이 맥에서는 못 봤다 — 알려진 OpenSSH·화면 공유 형식(Q97).
        (.remote, "(" + remoteImages.map { #"(process == "\#(($0 as NSString).lastPathComponent)" AND processImagePath == "\#($0)")"# }.joined(separator: " OR ") + #") AND (eventMessage CONTAINS "Failed password" OR eventMessage CONTAINS "Invalid user" OR eventMessage CONTAINS "Authentication: FAILED")"#,
         Set(remoteImages)),
        (.screenLock, #"process == "loginwindow" AND processImagePath == "\#(loginwindowPath)" AND subsystem == "com.apple.loginwindow.logging" AND category == "Standard" AND eventMessage CONTAINS "INCORRECT password""#,
         [loginwindowPath]),
    ]

    /// `log show --style ndjson`의 한 줄에서 쓰는 칸.
    struct Line: Decodable {
        var eventMessage: String?
        var processImagePath: String?
        var timestamp: String?
    }

    /// 실행 파일이 맞는 줄만 사건으로 바꾼다. 마지막 요약 줄(`count`·`finished`)과 깨진 줄은 건너뛴다.
    static func parse(_ output: Data, kind: Kind, images: Set<String>, rules: Rules) -> [Event] {
        let decoder = JSONDecoder()
        let dates = DateFormatter()
        dates.locale = Locale(identifier: "en_US_POSIX")
        dates.dateFormat = "yyyy-MM-dd HH:mm:ss.SSSSSSZ"
        var events: [Event] = []
        for line in output.split(separator: UInt8(ascii: "\n")) where line.first == UInt8(ascii: "{") {
            guard let row = try? decoder.decode(Line.self, from: Data(line)), let message = row.eventMessage,
                  let image = row.processImagePath, images.contains(image),
                  let stamp = row.timestamp, let at = dates.date(from: stamp) else { continue }
            if let event = event(kind, message: message, at: at, stamp: stamp, image: image, rules: rules) { events.append(event) }
        }
        return events
    }

    static func event(_ kind: Kind, message: String, at: Date, stamp: String, image: String, rules: Rules) -> Event? {
        func clip(_ text: some StringProtocol) -> String { String(text.prefix(maxFieldChars)) }
        func make(_ a: some StringProtocol, _ b: some StringProtocol, hit: String = "", count: Int = 1, parsed: Bool = true) -> Event {
            Event(kind: kind, at: at, stamp: clip(stamp), a: clip(a), b: clip(b), hit: clip(hit), count: count, parsed: parsed)
        }
        switch kind {
        case .admin:
            // `'`로 나눈 조각 중 `/`로 시작하는 것을 모두 경로로 보고 가장 위험한 것을 고른다 — 경로 안에 `'`·`[`·줄바꿈을 넣어 글을
            // 옮겨도 어느 조각이든 판정한다(보안 리뷰 M2·L1). 받은 쪽은 첫 경로, 요청한 쪽은 마지막 경로로 보인다.
            guard message.hasPrefix("Succeeded authorizing right 'system.privilege.admin' by client '") else { return nil }
            let paths = message.split(separator: "'", omittingEmptySubsequences: true).map(String.init).filter { $0.hasPrefix("/") }
            guard let client = paths.first, let creator = paths.last else { return make("", "", parsed: false) }
            let hit = paths.max { (classify($0, rules: rules)?.rank ?? -1) < (classify($1, rules: rules)?.rank ?? -1) } ?? client
            return make(client, creator, hit: hit)
        case .sudo:
            // `<사용자> : <N> incorrect password attempt(s) ; TTY=<tty> ; PWD=… ; USER=root ; COMMAND=…`(WO-17 실측)
            guard let match = message.firstMatch(of: #/^(\S+) : (\d{1,6}) incorrect password attempts? ;/#) else { return nil }
            let tty = message.firstMatch(of: #/TTY=(\S+)/#).map { $0.output.1 } ?? ""
            return make(match.output.1, tty, count: min(Int(match.output.2) ?? 1, 100))
        case .screenLock:
            // 틀린 비밀번호 한 번에 `authFailWithMessage` 줄이 여럿 — "INCORRECT password"가 든 줄만 센다(WO-17 실측).
            guard message.contains("authFailWithMessage"), message.contains("INCORRECT password") else { return nil }
            return make("", "")
        case .remote:
            // 주소는 끝에 고정된 자리에서 — 사용자 이름에 ` from <주소>`를 넣어 바꿔치지 못하게(보안 리뷰 L3).
            let service = (image as NSString).lastPathComponent
            if message.contains("Failed password") || message.contains("Invalid user"),
               let match = message.firstMatch(of: #/ from (\S+) port \d+(?: ssh2)?$/#) {
                return make(match.output.1, service)
            }
            if message.contains("Authentication: FAILED"), let match = message.firstMatch(of: #/ :: Viewer Address: (\S+) :: Type: [^:]*$/#) {
                return make(match.output.1, service)
            }
            return nil
        }
    }
}

// MARK: - 수집

extension LogAuthCheck {
    static func collect(_ ctx: CheckContext, from start: Date, rules: Rules) async -> Collected {
        let clock = ContinuousClock()
        // 엔진이 준 시간보다 길게 읽으면 검사 전체가 실패한다(설계 재리뷰 L) — 그 안에서, 저장할 여유를 남기고.
        let deadline = clock.now + min(readBudget, (ctx.budget ?? .seconds(20)) - .seconds(3))
        var collected = Collected()
        for query in queries {
            let remaining = deadline - clock.now
            guard remaining > .seconds(1) else {
                collected.unseen.insert(query.kind)
                continue
            }
            let args = ["show", "--style", "ndjson", "--info", "--start", "@\(Int(start.timeIntervalSince1970))", "--predicate", query.predicate]
            guard let output = try? await ctx.runner.run("/usr/bin/log", args, timeout: min(queryTimeout, remaining), maxBytes: maxOutputBytes) else {
                collected.unseen.insert(query.kind)
                continue
            }
            // 상한에 걸리면 `CommandRunner`가 멈추게 해 종료 코드가 다를 수 있다 — 상한부터 본다.
            if output.truncated { collected.overflow.insert(query.kind) }
            guard output.succeeded, !output.truncated else {
                collected.unseen.insert(query.kind)
                continue
            }
            collected.events += parse(output.stdout, kind: query.kind, images: query.images, rules: rules)
        }
        return collected
    }
}
