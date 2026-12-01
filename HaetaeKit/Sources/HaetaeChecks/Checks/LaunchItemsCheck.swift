import CryptoKit
import Foundation
import HaetaeShared

/// 검사 ② 자동 실행 항목(WO-16 2단계, 3-5 ②, Q86·Q87). 시스템 `/Library/LaunchAgents`·`/Library/LaunchDaemons`와 호출 사용자의
/// `~/Library/LaunchAgents`를 본다. `sfltool dumpbtm`은 Q86으로 뺐다. 수집(`collect`)과 판정(`evaluate` — 순수 함수)을 나눈다(WO-15와 같다).
public struct LaunchItemsCheck: SecurityCheck {
    public let id = "persistence.launch-items"
    /// 항목마다 plist 해석(약 6ms)과 시스템 항목의 codesign(수십 ms)을 차례로 돈다. 서명 확인은 따로 `signatureBudget` 안에서.
    public let timeout: Duration = .seconds(20)
    public let needsBaseline = true
    public let baselineVersion = 1

    public init() {}

    public func run(_ ctx: CheckContext) async throws -> CheckResult {
        let baseline: Baseline? = try ctx.baseline.map { try JSONWire.decode($0, maxBytes: Self.maxBaselineBytes) }
        let collected = try await Self.collect(ctx)
        let (findings, next) = Self.evaluate(collected, baseline: baseline, rules: Rules(patterns: ctx.patterns), checkID: id, now: Date())
        // 못 본 폴더의 기준값은 옛 값 그대로 옮긴다 — `partial`이어도 합친 기준값을 저장한다(WO-15).
        return CheckResult(findings: findings, newBaseline: try JSONWire.encode(next), partial: collected.partial, baselineKeepsUnseen: true)
    }

    static let daemonFolder = "/Library/LaunchDaemons"
    static let systemFolders = ["/Library/LaunchAgents", daemonFolder]
    static let userFolder = "Library/LaunchAgents"
    /// 폴더 하나에서 볼 항목 수. 공격자가 수만 개를 만들어 검사를 붙잡지 못하게(WO-16 본문).
    static let maxEntries = 500
    /// 변화 감지(새 항목·바뀜)를 받아들이기 전에 패널에 남기는 시간(Q91 1번). other-locations도 쓴다.
    static let acceptChangeAfter: TimeInterval = 24 * 3_600
    /// 한 번에 해석할 plist 수(해석 서비스 약 6ms × 수).
    static let maxParsed = 300
    /// 한 번에 서명을 볼 실행 파일 수와 시간(codesign 두 번씩). 넘으면 "너무 많아 일부만 봄" + partial.
    static let maxSignatureChecks = 100
    static let signatureBudget: Duration = .seconds(8)
    static let maxPlistBytes = 1_000_000
    static let maxBaselineBytes = 4_000_000
    /// 지운 항목을 기억하는 수와 기간 — "지웠다 다시 생김"(높음)은 짧은 사이에 다시 쓰는 것을 노린다. 몇 달 뒤 다시 설치한 앱은 새 항목이다.
    static let maxRemoved = 500
    static let removedMemory: TimeInterval = 7 * 86_400
}

// MARK: - 값

extension LaunchItemsCheck {
    enum Scope: String, Codable, Sendable {
        case system, user
    }

    /// 자동 실행 plist 하나에서 읽은 것.
    struct Item: Equatable, Sendable {
        var path: String
        var scope: Scope
        var label: String?
        /// `Program` 또는 `ProgramArguments[0]`.
        var program: String?
        var arguments: [String]
        var workingDirectory: String?
        var environmentKeys: [String]
        var runAtLoad: Bool
        var keepAlive: Bool
        /// plist 내용의 sha256(지문 contentHash, D18).
        var sha256: String
        /// nil이면 서명을 보지 않았다(사용자 항목 — root가 사용자 파일을 codesign에 넘기지 않는다, 상한, root 소유가 아닌 실행 파일).
        var signature: CodeSignatureProbe.Signature?
        /// 시스템 항목의 실행 파일이 root만 쓸 수 있는 곳의 root 소유 일반 파일이 아니다(링크·주인 다름·쓸 수 있는 폴더 — 없는 파일과
        /// root만 읽는 파일은 아님). 데몬이면 권한 상승 구멍이고, `com.apple.`이면 사칭이다.
        var programUntrusted = false
        /// `programUntrusted`를 낸 파일(실행 파일 또는 인터프리터 스크립트).
        var untrustedTarget: String?
        /// 서명을 보려 했지만 `codesign`이 시간을 넘기거나 출력을 읽지 못했다(상한에 걸려 안 본 것과 다르다).
        var signatureFailed = false

        init(path: String, scope: Scope, label: String?, program: String?, arguments: [String], workingDirectory: String? = nil,
             environmentKeys: [String], runAtLoad: Bool, keepAlive: Bool, sha256: String, signature: CodeSignatureProbe.Signature? = nil) {
            self.path = path
            self.scope = scope
            self.label = label
            self.program = program
            self.arguments = arguments
            self.workingDirectory = workingDirectory
            self.environmentKeys = environmentKeys
            self.runAtLoad = runAtLoad
            self.keepAlive = keepAlive
            self.sha256 = sha256
            self.signature = signature
        }

        /// 기준값 키: 경로와 Label(지문 subject와 같다). 경로에는 NUL이 들어갈 수 없어 구분자로 쓴다 — 이름의 줄바꿈과 섞이지 않게.
        var key: String { "\(path)\u{0}\(label ?? "")" }
    }

    /// 읽지 못했거나 이상한 항목.
    struct Oddity: Equatable, Sendable {
        enum Problem: String, Sendable {
            /// 링크·폴더·FIFO 등 — launchd 폴더의 `.plist`가 일반 파일이 아니다.
            case notRegularFile
            /// 자동 실행 폴더 자체가 링크다 — 안을 보지 못한다.
            case folderIsLink
            /// 시스템 폴더인데 root 소유가 아니거나, 사용자 폴더인데 그 사용자 소유가 아니다.
            case wrongOwner
            /// root만 읽을 수 있는 시스템 plist — 경로만 보이고 내용은 모른다.
            case contentRootOnly
            /// 해석하지 못했다(공격자가 일부러 만들 수 있다 — 8장 "`failed`는 파일별 Finding").
            case unparsable
            case tooLarge
        }

        var path: String
        var scope: Scope
        var problem: Problem
    }

    struct Collected: Equatable, Sendable {
        var items: [Item] = []
        var oddities: [Oddity] = []
        /// 끝까지 본 폴더. 못 본 폴더(사용자를 모름, 나열 실패)의 기준값은 그대로 둔다.
        var seenFolders: Set<String> = []
        /// 상한에 걸린 폴더(또는 서명 확인) → 이유.
        var overflow: [String: String] = [:]
        var partial = false
    }

    /// 기준값(D7): 항목 키 → 실행 대상 요약. 중간 이상을 낸 항목은 넣지 않는다(Q51) — 그 키는 `flagged`에 따로 둬 사라지는 것을 안다.
    /// 지운 항목은 시각과 함께 기억한다(7일).
    struct Baseline: Codable, Equatable, Sendable {
        struct Entry: Codable, Equatable, Sendable {
            var label: String?
            /// 실행 파일과 인자를 합친 것의 sha256.
            var programHash: String
            var teamID: String?
        }

        /// 받아들이기를 기다리는 변화(새 항목·바뀜) — 처음 본 시각과 그때의 값. 같은 값으로 24시간이 지나면 `items`에 넣는다(Q91 1번).
        struct Pending: Codable, Equatable, Sendable {
            var since: Date
            var entry: Entry
        }

        var items: [String: Entry] = [:]
        /// 이번에 위험으로 알린(기준값에 없는) 항목. 사라지면 지운 것으로 기억해 다시 생기면 높음(WO-16 2단계 설계 리뷰 M1).
        var flagged: Set<String> = []
        var removed: [String: Date] = [:]
        var pending: [String: Pending] = [:]
        /// 지웠다 다시 생긴 항목 → 사라졌던 시각. 있는 동안 계속 "다시 생김"이다(받아들이지 않는다, Q91 1번).
        var reappeared: [String: Date] = [:]
        /// 이번에 서명을 확인하지 못한 시스템 항목. 두 번 이어지면 중간으로 올린다(한 번은 바쁜 탓일 수 있다, Q60 리뷰 L).
        var signatureFailures: Set<String> = []
    }

    /// 패턴 팩(D23). 기본값은 여기 한 곳 — 팩은 더하기만 한다(WO-15와 같다).
    struct Rules: Equatable, Sendable {
        var interpreters: [String]
        var launchers: [String]
        var riskyPrefixes: [String]
        var applePrefixes: [String]

        static let defaultInterpreters = ["sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "osascript", "python", "perl", "ruby", "node", "php", "tclsh", "swift"]
        /// 다른 프로그램을 띄우는 도구 — 그 뒤의 인자가 실제로 실행되는 것이다(인자 모양으로 규칙을 피하지 못하게, 2단계 보안 리뷰 M2).
        static let defaultLaunchers = ["env", "arch", "nohup", "caffeinate", "nice", "time", "open"]
        /// 숨김 경로 말고도 실행 파일을 두면 수상한 곳(누구나 쓰는 임시·공유 폴더, 사용자별 임시 폴더). 대소문자는 무시한다(APFS).
        static let defaultRiskyPrefixes = ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/users/shared/", "/private/var/folders/", "/var/folders/"]
        /// Apple이 자기 스크립트를 두는 곳.
        static let defaultApplePrefixes = ["/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/"]

        init(interpreters: [String] = defaultInterpreters, launchers: [String] = defaultLaunchers, riskyPrefixes: [String] = defaultRiskyPrefixes,
             applePrefixes: [String] = defaultApplePrefixes) {
            self.interpreters = interpreters
            self.launchers = launchers
            self.riskyPrefixes = riskyPrefixes
            self.applePrefixes = applePrefixes
        }

        init(patterns: JSONValue) {
            func merged(_ key: String, _ defaults: [String]) -> [String] {
                defaults + (patterns[key]?.strings ?? []).filter { !$0.isEmpty && !defaults.contains($0) }
            }
            self.init(interpreters: merged("interpreters", Self.defaultInterpreters), launchers: merged("launchers", Self.defaultLaunchers),
                      riskyPrefixes: merged("riskyPrefixes", Self.defaultRiskyPrefixes).map { $0.lowercased() })
        }
    }

    /// 실제로 실행되는 것(실행기를 걷어 낸 뒤).
    struct Execution: Equatable, Sendable {
        /// 실행 파일(실행기를 걷어 낸 뒤의 첫 명령).
        var program: String?
        /// 인터프리터면 그 이름.
        var interpreter: String?
        /// 인터프리터에 넘긴 스크립트 경로.
        var scripts: [String] = []
        /// `-c`·`-e`로 넘긴 코드.
        var inlineCode: [String] = []
    }
}

// MARK: - 판정

extension LaunchItemsCheck {
    static func evaluate(_ collected: Collected, baseline: Baseline?, rules: Rules, checkID: String, now: Date) -> (findings: [Finding], baseline: Baseline) {
        var findings: [Finding] = []
        var next = baseline ?? Baseline()
        let firstRun = baseline == nil
        next.flagged = []
        next.signatureFailures = []

        for item in collected.items {
            // 수준, 제목, 증거 한 줄, 변화 감지인지(새 항목·바뀜·다시 생김 — Q89 1번: 한 번 알리면 기준값에 넣는다).
            var reasons: [(RiskLevel, String, String, Bool)] = []
            let name = oneLine(item.label ?? (item.path as NSString).lastPathComponent)
            let execution = execution(item, rules: rules)
            if let dyld = item.environmentKeys.first(where: { $0.uppercased().hasPrefix("DYLD_") }) {
                reasons.append((.high, "DYLD 환경 변수를 넣는 자동 실행 항목: \(name)", "EnvironmentVariables에 \(oneLine(dyld))가 있습니다 — 다른 프로그램에 코드를 주입할 수 있습니다.", false))
            }
            if let risky = riskyPath(item, execution: execution, rules: rules) {
                reasons.append((.high, "숨김·임시 경로를 실행하는 자동 실행 항목: \(name)", "\(oneLine(risky))을(를) 실행합니다.", false))
            } else if !execution.inlineCode.isEmpty {
                // 코드를 인자에 바로 넣으면 경로 규칙을 피할 수 있다 — 첫 실행에도 중간으로 드러낸다(2단계 보안 리뷰 M2).
                reasons.append((.medium, "인라인 코드를 실행하는 자동 실행 항목: \(name)", "\(execution.interpreter ?? "인터프리터")에 코드를 바로 넘깁니다(-c·-e).", false))
            }
            if let problem = appleImpersonation(item, execution: execution, rules: rules) {
                reasons.append((.high, "Apple 이름을 쓰지만 Apple 것이 아닌 자동 실행 항목: \(name)", problem, false))
            } else if item.programUntrusted, item.path.hasPrefix(daemonFolder + "/") {
                // root로 도는 데몬이 사용자가 바꿀 수 있는 실행 파일·스크립트를 가리킨다 — 앱 번들을 통째로 바꿔 서명 팀 바뀜(Q92)을 피하는
                // 길이기도 하다(Q60 리뷰 보안 M2). 받아들이지 않는다.
                reasons.append((.high, "root로 도는 자동 실행 항목이 바꿀 수 있는 실행 파일을 가리킴: \(name)",
                                "\(item.untrustedTarget.map(oneLine) ?? "실행 파일")이(가) root만 쓸 수 있는 곳의 root 소유 파일이 아닙니다(사용자 소유·링크·여럿이 쓰는 폴더·그룹 쓰기) — 그 파일을 바꾸면 root로 실행됩니다.", false))
            } else if item.programUntrusted, item.scope == .system, item.untrustedTarget == execution.program, baseline?.items[item.key]?.teamID != nil {
                // 팀은 실행 파일의 것이라 실행 파일에서 났을 때만 본다 — 스크립트를 돌리는 항목은 팀이 인터프리터(Apple) 것이다(Q60 재리뷰 보안 L).
                // 시스템 LaunchAgent는 로그인한 모든 사용자 권한으로 돈다. 서명을 보던 실행 파일이 바꿀 수 있는 파일로 바뀌었으면 바꿔치기일 수
                // 있다(Q60 재리뷰 보안 L) — 처음부터 그런 것(끌어다 설치한 앱)은 소음이라 보지 않는다.
                reasons.append((.medium, "시스템 자동 실행 항목의 실행 파일이 바꿀 수 있는 파일로 바뀜: \(name)",
                                "이전에는 서명을 확인한 root 소유 파일이었습니다 — 다른 사용자의 세션에서도 실행됩니다.", false))
            }
            let old = baseline?.items[item.key]
            // 서명을 못 본 회차에는 옛 팀 ID를 그대로 둔다 — 다음에 다시 보면 "바뀜"이 거짓으로 뜨지 않게(설계 리뷰 L1).
            let entry = Baseline.Entry(label: item.label, programHash: programHash(item), teamID: item.signature?.teamID ?? (item.signature == nil ? old?.teamID : nil))
            if !firstRun {
                if let old {
                    if old.programHash != entry.programHash {
                        reasons.append((.medium, "자동 실행 항목의 실행 대상이 바뀜: \(name)", "이전과 실행 파일·인자가 다릅니다.", true))
                    }
                    // 이전 팀이 없었으면(서명을 못 본 회차) 채우기만 한다 — 거짓 "바뀜"이 뜨지 않게(Q93 재리뷰 설계 L2).
                    if item.signature != nil, let oldTeam = old.teamID, oldTeam != entry.teamID {
                        if item.scope == .system {
                            // 시스템 항목(데몬은 root로 돈다)의 실행 파일이 다른 업체 것으로 바뀌었다 — 받아들이지 않는다(Q92 1번). 관리자 사용자의
                            // 악성코드는 `/Applications` 앱을 바꿀 수 있다.
                            reasons.append((.high, "시스템 자동 실행 항목의 서명 팀이 바뀜: \(name)", "이전 팀 \(oldTeam), 지금 \(entry.teamID ?? "없음") — 실행 파일이 다른 업체 것으로 바뀌었습니다.", false))
                        } else {
                            reasons.append((.medium, "자동 실행 항목의 서명이 바뀜: \(name)", "이전 팀: \(oldTeam), 지금: \(entry.teamID ?? "없음").", true))
                        }
                    }
                    if item.scope == .system, item.signatureFailed, let oldTeam = old.teamID {
                        // 바꿔치기하면서 `codesign`을 붙잡으면 팀 바뀜이 조용히 넘어간다 — 확인 못 한 것을 드러낸다(Q93 재리뷰 보안 L). 한 번은
                        // 바쁜 탓일 수 있어 낮음, 두 번 이어지면 중간(Q60 리뷰 L).
                        next.signatureFailures.insert(item.key)
                        let level: RiskLevel = baseline?.signatureFailures.contains(item.key) == true ? .medium : .low
                        reasons.append((level, "시스템 자동 실행 항목의 서명을 확인하지 못함: \(name)", "이전 팀 \(oldTeam) — codesign이 시간 안에 끝나지 않았거나 출력을 읽지 못했습니다.", false))
                    }
                } else if let removedAt = baseline?.reappeared[item.key] ?? baseline?.removed[item.key].flatMap({ now.timeIntervalSince($0) <= removedMemory ? $0 : nil }) {
                    // 받아들이지 않는다 — 지울 때까지 남는다(Q91 1번).
                    next.reappeared[item.key] = removedAt
                    reasons.append((.high, "지웠던 자동 실행 항목이 다시 생김: \(name)", "\(removedAt.formatted(.iso8601))에 사라졌던 항목이 다시 나타났습니다 — 지워도 다시 쓰는 악성코드일 수 있습니다.", false))
                } else {
                    reasons.append((.medium, "새 자동 실행 항목: \(name)", "이전 검사에 없던 항목입니다.", true))
                }
            }

            next.removed[item.key] = nil
            // 내용 규칙(DYLD·숨김 경로·인라인 코드·Apple 사칭·다시 생김·시스템 서명 팀 바뀜)에 걸린 항목은 기준값에 넣지 않는다(Q51) — 있는
            // 동안 계속 보이고, 사라지는 것은 `flagged`로 안다. 변화 감지(새 항목·바뀜)만 걸렸으면 같은 값으로 24시간 보인 뒤 기준값에 넣는다
            // (Q89·Q91 1번) — 알림이 꺼져 있거나 자리를 비워도 패널에서 볼 수 있게, 앱을 설치할 때마다 생기는 항목이 영영 위험으로 남지 않게.
            let contentRisk = reasons.contains { !$0.3 && $0.0.rank >= RiskLevel.medium.rank }
            if contentRisk {
                next.flagged.insert(item.key)
                next.pending[item.key] = nil
            } else if reasons.contains(where: \.3) {
                if let pending = baseline?.pending[item.key], pending.entry == entry {
                    if now.timeIntervalSince(pending.since) >= acceptChangeAfter {
                        next.items[item.key] = entry
                        next.pending[item.key] = nil
                        reasons.removeAll { $0.3 }
                    }
                } else {
                    next.pending[item.key] = Baseline.Pending(since: now, entry: entry)
                }
            } else {
                next.items[item.key] = entry
                next.pending[item.key] = nil
            }
            guard let top = reasons.max(by: { $0.0.rank < $1.0.rank }) else { continue }
            let evidence = ([describe(item)] + reasons.map(\.2)).joined(separator: "\n")
            // 변화 감지만이면 실행 대상으로 지문을 만든다 — plist를 다시 쓰기만 하는 업데이터가 24시간 기다림 중에 또 알리지 않게(Q93 재리뷰 설계 L3).
            let contentHash = contentRisk ? item.sha256 : "\(entry.programHash):\(entry.teamID ?? "")"
            findings.append(finding(checkID, subject: item.key, contentHash: contentHash, level: top.0, title: top.1, evidence: evidence, now: now))
        }

        for oddity in collected.oddities {
            // 사용자 폴더의 이상한 항목은 launchd가 따라 올릴 수 있어(링크) 높음. 시스템 폴더는 root·관리자만 쓸 수 있어 중간.
            let userScope = oddity.scope == .user
            let (level, title, detail): (RiskLevel, String, String) = switch oddity.problem {
            case .notRegularFile: (userScope ? .high : .medium, "자동 실행 폴더에 파일이 아닌 항목", "일반 파일이 아닙니다(링크·폴더 등) — 안의 내용을 보지 못합니다.")
            case .folderIsLink: (.high, "자동 실행 폴더가 링크로 바뀜", "폴더가 링크라 안을 보지 못합니다 — 항목을 숨기려는 것일 수 있습니다.")
            case .wrongOwner: (.medium, "주인이 맞지 않는 자동 실행 항목", "시스템 폴더인데 root 소유가 아니거나, 사용자 폴더인데 그 사용자 소유가 아닙니다.")
            case .contentRootOnly: (.medium, "내용을 볼 수 없는 자동 실행 항목", "root만 읽을 수 있는 plist라 내용을 보지 않았습니다(다른 사용자에게 보내지 않기 위해).")
            case .unparsable: (userScope ? .high : .medium, "해석하지 못한 자동 실행 plist", "plist로 읽을 수 없습니다 — 일부러 깨뜨린 파일일 수 있습니다.")
            case .tooLarge: (.medium, "너무 큰 자동 실행 plist", "크기 상한(\(maxPlistBytes)바이트)을 넘습니다.")
            }
            findings.append(finding(checkID, subject: oddity.path, contentHash: oddity.problem.rawValue, level: level, title: title, evidence: "파일: \(oneLine(oddity.path))\n\(detail)", now: now))
        }

        for (place, reason) in collected.overflow.sorted(by: { $0.key < $1.key }) {
            findings.append(finding(checkID, subject: "overflow:\(place)", contentHash: "", level: .high, title: "자동 실행 항목이 너무 많아 일부만 봄",
                                    evidence: "\(oneLine(place)): \(reason). 항목을 쏟아내 검사를 피하려는 것일 수 있습니다.", now: now))
        }

        // 본 폴더에서 사라진 항목(정상으로 받아들인 것과 위험으로 알린 것 모두)은 지운 것으로 기억한다. 못 본 폴더의 항목은 그대로 둔다.
        let present = Set(collected.items.map(\.key))
        let known = Set(next.items.keys).union(baseline?.flagged ?? []).union(next.pending.keys)
        for key in known where !present.contains(key) {
            guard let folder = folder(ofKey: key), collected.seenFolders.contains(folder) else {
                if baseline?.flagged.contains(key) == true { next.flagged.insert(key) }   // 못 본 폴더 — 그대로 기억
                continue
            }
            next.items[key] = nil
            next.pending[key] = nil
            next.reappeared[key] = nil
            next.removed[key] = now
        }
        next.removed = next.removed.filter { now.timeIntervalSince($0.value) <= removedMemory }
        if next.removed.count > maxRemoved {
            for (key, _) in next.removed.sorted(by: { $0.value < $1.value }).prefix(next.removed.count - maxRemoved) { next.removed[key] = nil }
        }
        return (findings, next)
    }

    /// 실행기(`env`·`arch`·`nohup`…)를 걷어 내고 실제로 실행되는 것과 인터프리터에 넘긴 스크립트·코드를 찾는다.
    static func execution(_ item: Item, rules: Rules) -> Execution {
        var words = item.arguments.isEmpty ? [item.program].compactMap(\.self) : item.arguments
        if let program = item.program, !item.arguments.isEmpty, item.arguments.first != program { words = [program] + item.arguments.dropFirst() }
        var index = 0
        // 실행기는 여러 겹일 수 있다(`nohup arch -arm64 …`). 실행기의 옵션(`-x`, `-arm64`, `KEY=값`)은 건너뛴다.
        while index < words.count, rules.launchers.contains(baseName(words[index])) {
            index += 1
            while index < words.count, words[index].hasPrefix("-") || words[index].contains("=") { index += 1 }
        }
        guard index < words.count else { return Execution(program: item.program) }
        var result = Execution(program: words[index])
        let name = baseName(words[index])
        guard let interpreter = rules.interpreters.first(where: { name == $0 || name.hasPrefix($0) && name.dropFirst($0.count).allSatisfy { $0.isNumber || $0 == "." } }) else {
            return result
        }
        result.interpreter = interpreter
        var rest = Array(words[(index + 1)...])
        while let first = rest.first {
            rest.removeFirst()
            if interpreterValueOptions.contains(first) {
                // 값을 받는 옵션(`osascript -l AppleScript -e …`, `bash -o posix -c …`) — 값을 스크립트로 보지 않는다(2단계 재리뷰 설계 L1).
                if !rest.isEmpty { rest.removeFirst() }
            } else if first == "-c" || first == "-e" || (first.hasPrefix("-") && (first.hasSuffix("c") || first.hasSuffix("e")) && !first.hasPrefix("--")) {
                if let code = rest.first { result.inlineCode.append(code); rest.removeFirst() }
            } else if !first.hasPrefix("-") {
                // 첫 비옵션 인자가 스크립트다(그 뒤는 스크립트의 인자).
                result.scripts.append(first)
                break
            }
        }
        return result
    }

    /// 실행되는 것이 숨김 경로(`.`로 시작하는 성분)나 임시·공유 폴더에 있으면 그 경로. 인라인 코드 안의 경로도 본다.
    /// 상대 경로면 `WorkingDirectory`를 본다. 대소문자는 무시한다(APFS).
    static func riskyPath(_ item: Item, execution: Execution, rules: Rules) -> String? {
        var candidates = [execution.program].compactMap(\.self) + execution.scripts
        candidates += execution.inlineCode.flatMap(pathTokens)
        if let workingDirectory = item.workingDirectory, candidates.contains(where: { !$0.hasPrefix("/") && !$0.hasPrefix("~") }) {
            candidates.append(workingDirectory)
        }
        return candidates.first { isRiskyPath($0, rules: rules) }
    }

    /// 숨김 경로이거나 임시·공유 폴더 안(그 폴더 자체도 — `cd /Users/Shared; ./a`). 대소문자는 무시한다(APFS).
    static func isRiskyPath(_ path: String, rules: Rules) -> Bool {
        let lower = path.lowercased() + "/"
        return isHiddenPath(path) || rules.riskyPrefixes.contains { lower.hasPrefix($0) }
    }

    /// 인라인 코드에서 경로로 보이는 낱말(`/`·`~/`·`$HOME/`로 시작).
    static func pathTokens(_ code: String) -> [String] {
        code.split(whereSeparator: { $0.isWhitespace || "'\";&|()`".contains($0) })
            .map(String.init)
            .filter { $0.hasPrefix("/") || $0.hasPrefix("~/") || $0.hasPrefix("$HOME/") || $0.hasPrefix("${HOME}/") }
    }

    /// `com.apple.` 이름(Label·파일 이름)인데 Apple 것이 아니면 그 이유. Apple은 자기 자동 실행 항목을 `/System/Library`에 둔다 —
    /// 사용자 폴더의 `com.apple.`은 늘, 시스템 폴더의 것은 인터프리터를 돌리거나·상대 경로이거나·Apple 자체 서명이 아니면 높음
    /// (인자와 상관없이 — `/bin/zsh -c "curl … | sh"`가 통과하지 못하게, 2단계 설계 리뷰 M3). 서명을 못 봤으면 그 판단만 빠진다.
    static func appleImpersonation(_ item: Item, execution: Execution, rules: Rules) -> String? {
        let fileName = (item.path as NSString).lastPathComponent
        guard (item.label ?? "").hasPrefix("com.apple.") || fileName.hasPrefix("com.apple.") else { return nil }
        if item.scope == .user {
            return "Apple은 사용자 폴더에 자동 실행 항목을 두지 않습니다."
        }
        if let interpreter = execution.interpreter {
            return "\(interpreter) 인터프리터를 실행합니다 — Apple의 자동 실행 항목은 /System/Library에 있습니다."
        }
        guard let program = execution.program, program.hasPrefix("/") else {
            return "실행 파일이 절대 경로가 아닙니다."
        }
        if item.programUntrusted {
            return "실행 파일 \(oneLine(program))이(가) root만 쓸 수 있는 곳의 root 소유 파일이 아닙니다 — Apple 실행 파일은 늘 그렇습니다."
        }
        if let signature = item.signature, !signature.isApple, !signature.appleUnknown {
            return "실행 파일 \(oneLine(program))이(가) Apple 서명이 아닙니다(\(signatureText(signature)))."
        }
        return nil
    }

    /// 인터프리터 옵션 중 다음 낱말을 값으로 받는 것. shortcut: 흔한 것만 — 모르는 옵션 뒤의 `-c`는 놓친다, 실측에서 나오면 더한다.
    static let interpreterValueOptions: Set<String> = ["-l", "-s", "-o", "-O", "+o", "+O", "--rcfile", "--init-file", "-W", "-X", "-I", "-r", "-C", "--require"]

    static func isHiddenPath(_ path: String) -> Bool {
        path.split(separator: "/").contains { $0.hasPrefix(".") && $0 != "." && $0 != ".." }
    }

    static func baseName(_ path: String) -> String {
        (path as NSString).lastPathComponent.lowercased()
    }

    static func programHash(_ item: Item) -> String {
        let joined = ([item.program ?? ""] + item.arguments + [item.workingDirectory ?? ""]).joined(separator: "\u{0}")
        return lowercaseHex(SHA256.hash(data: Data(joined.utf8)))
    }

    static func folder(ofKey key: String) -> String? {
        key.split(separator: "\u{0}", maxSplits: 1, omittingEmptySubsequences: false).first.map { ($0 as NSString).deletingLastPathComponent }
    }

    static func signatureText(_ signature: CodeSignatureProbe.Signature) -> String {
        if signature.isApple { return "Apple" }
        if !signature.isSigned { return "서명 없음" }
        if signature.isAdHoc { return "ad-hoc 서명" }
        return signature.teamID.map { "팀 \(oneLine($0))" } ?? "팀 없음"
    }

    /// 파일 이름·Label·인자는 공격자가 고른 글이다 — 줄바꿈을 없애 한 줄로 넣는다(APFS는 이름에 줄바꿈을 허용 — "서명: Apple" 같은 가짜
    /// 증거 줄을 만들지 못하게, WO-16 1단계 보안 리뷰 의견).
    static func oneLine(_ text: String) -> String { Finding.displaySafe(text, multiline: false) }

    static func describe(_ item: Item) -> String {
        var lines = ["파일: \(oneLine(item.path))", "Label: \(item.label.map(oneLine) ?? "(없음)")"]
        let command = ([item.program].compactMap(\.self) + item.arguments.dropFirst()).map(oneLine).joined(separator: " ")
        lines.append("실행: \(command.isEmpty ? "(없음)" : command)")
        if let workingDirectory = item.workingDirectory { lines.append("작업 폴더: \(oneLine(workingDirectory))") }
        var flags: [String] = []
        if item.runAtLoad { flags.append("RunAtLoad") }
        if item.keepAlive { flags.append("KeepAlive") }
        if !flags.isEmpty { lines.append("시작: \(flags.joined(separator: ", "))") }
        lines.append("서명: \(item.signature.map(signatureText) ?? (item.scope == .user ? "보지 않음(사용자 항목)" : "확인 못 함"))")
        return lines.joined(separator: "\n")
    }

    private static func finding(_ checkID: String, subject: String, contentHash: String, level: RiskLevel, title: String, evidence: String, now: Date) -> Finding {
        Finding(checkID: checkID, title: title, evidence: evidence, ruleLevel: level,
                fingerprint: Fingerprint.make(checkID: checkID, subject: subject, contentHash: contentHash), observedAt: now)
    }
}

// MARK: - 수집

extension LaunchItemsCheck {
    static func collect(_ ctx: CheckContext) async throws -> Collected {
        var collected = Collected()
        var parseBudget = maxParsed
        for folder in systemFolders {
            try await collectFolder(folder, scope: .system, reader: .root, ctx: ctx, into: &collected, parseBudget: &parseBudget)
        }
        if let user = ctx.user {
            let folder = (user.home as NSString).appendingPathComponent(userFolder)
            try await collectFolder(folder, scope: .user, reader: user, ctx: ctx, into: &collected, parseBudget: &parseBudget)
        } else {
            // 사용자를 모르면 사용자 폴더는 못 본 것 — 그 기준값은 그대로 둔다.
            collected.partial = true
        }
        try await inspectSignatures(&collected, rules: Rules(patterns: ctx.patterns), ctx: ctx)
        return collected
    }

    /// 시스템 항목의 실행 파일 서명만 본다(Q87). 사용자 항목은 보지 않는다 — 실행 파일 경로는 공격자가 정해, root `codesign`에 넘기면
    /// 공격자 파일을 root가 해석하고(T23), 다른 사용자 파일의 존재가 새며(D29), FIFO로 시간을 끌 수 있다(2단계 두 리뷰 M). 시스템 항목도
    /// root만 쓸 수 있는 폴더의 root 소유 일반 파일일 때만 넘긴다. `com.apple.` 이름부터 보고, 수·시간 상한을 넘으면 드러낸다.
    /// 서명은 실행기(`env` 등)를 걷어 낸 실제 실행 파일로 본다 — `env`만 보면 Apple 서명으로 통과한다(2단계 재리뷰 설계 M1).
    private static func inspectSignatures(_ collected: inout Collected, rules: Rules, ctx: CheckContext) async throws {
        let clock = ContinuousClock()
        let deadline = clock.now + signatureBudget
        var remaining = maxSignatureChecks
        let executions = collected.items.map { execution($0, rules: rules) }
        let order = collected.items.indices
            .filter { collected.items[$0].scope == .system && executions[$0].program?.hasPrefix("/") == true }
            .sorted { lhs, rhs in
                let a = (collected.items[lhs].label ?? "").hasPrefix("com.apple."), b = (collected.items[rhs].label ?? "").hasPrefix("com.apple.")
                return a && !b
            }
        // 바꿀 수 있는 파일인지는 상한 없이 모두 본다(파일 하나 열기라 싸다 — 상한에 걸린 뒤쪽 데몬이 빠지지 않게, Q60 재리뷰 보안 의견).
        // 인터프리터로 돌리는 스크립트도 실행되는 것이다(`/bin/bash /Library/…/run.sh`, Q60 재리뷰 설계 M1).
        var verified: [Int] = []
        for index in order {
            let targets = [executions[index].program].compactMap(\.self) + executions[index].scripts.filter { $0.hasPrefix("/") }
            var trusted = true
            for (position, target) in targets.enumerated() {
                do {
                    try await ctx.reader.verifyRootFile(path: target)
                } catch is CancellationError {
                    throw CancellationError()
                } catch SafeFileError.system(ENOENT), SafeFileError.rootOnly {
                    // 없는 파일은 실행되지 않고, root만 읽는 root 파일은 바꿀 수 없다(서명만 못 본다).
                    if position == 0 { trusted = false }
                } catch {
                    // root만 쓸 수 있는 root 소유 일반 파일이 아니다 — `codesign`에 넘기지 않는다. 데몬이면 권한 상승 구멍, `com.apple.`이면 사칭.
                    collected.items[index].programUntrusted = true
                    if collected.items[index].untrustedTarget == nil { collected.items[index].untrustedTarget = target }
                    if position == 0 { trusted = false }
                }
            }
            if trusted { verified.append(index) }
        }
        for index in verified {
            guard remaining > 0, clock.now < deadline else {
                collected.overflow["서명 확인"] = "\(maxSignatureChecks)개·\(signatureBudget) 상한을 넘습니다"
                collected.partial = true
                return
            }
            guard let program = executions[index].program else { continue }
            remaining -= 1
            collected.items[index].signature = await CodeSignatureProbe.inspect(program, runner: ctx.runner)
            collected.items[index].signatureFailed = collected.items[index].signature == nil
        }
    }

    private static func collectFolder(
        _ folder: String, scope: Scope, reader user: UserRecord, ctx: CheckContext, into collected: inout Collected, parseBudget: inout Int
    ) async throws {
        let listing: DirectoryListing
        do {
            listing = try await ctx.reader.list(directory: folder, asUser: user, maxEntries: maxEntries)
        } catch SafeFileError.system(ENOENT) {
            // 폴더가 없으면 항목도 없다(사용자 LaunchAgents는 없는 맥이 많다).
            collected.seenFolders.insert(folder)
            return
        } catch SafeFileError.symlink {
            collected.oddities.append(Oddity(path: folder, scope: scope, problem: .folderIsLink))
            collected.partial = true
            return
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            // 멈춘 마운트·권한 등. 그 폴더의 기준값은 그대로 두고 partial.
            collected.partial = true
            return
        }
        var complete = !listing.truncated
        if listing.truncated { collected.overflow[folder] = "\(maxEntries)개를 넘습니다" }

        for entry in listing.entries where entry.name.lowercased().hasSuffix(".plist") {
            let path = (folder as NSString).appendingPathComponent(entry.name)
            guard entry.kind == .file else {
                collected.oddities.append(Oddity(path: path, scope: scope, problem: .notRegularFile))
                continue
            }
            // 사용자 폴더의 root 소유 plist는 설치 프로그램이 둔 것이다(은행 보안 프로그램 등) — 사용자 권한 악성코드는 만들 수 없고, 그
            // 사용자 권한으로 읽으니 새는 것이 없다. 다른 항목처럼 판정한다(Q94 1번).
            guard entry.owner == user.uid || scope == .user && entry.owner == 0 else {
                collected.oddities.append(Oddity(path: path, scope: scope, problem: .wrongOwner))
                continue
            }
            guard parseBudget > 0 else {
                complete = false
                collected.overflow[folder] = "한 번에 해석할 수(\(maxParsed)개)를 넘습니다"
                break
            }
            parseBudget -= 1
            let data: Data
            let value: ParsedValue
            do {
                data = try await ctx.reader.read(path: path, asUser: user, maxBytes: maxPlistBytes, acceptRootOwned: scope == .user)
                value = try await ctx.parser.parse(data, as: .plist)
            } catch SafeFileError.tooLarge {
                collected.oddities.append(Oddity(path: path, scope: scope, problem: .tooLarge))
                continue
            } catch SafeFileError.rootOnly, SafeFileError.system(EACCES) {
                // 경로만 보이는 항목으로 남긴다 — partial로 두면 이 검사의 해결 판정이 영영 막힌다(2단계 보안 리뷰 L). 사용자 폴더에 그 사용자가
                // 못 읽는 root 파일(하드링크 등)을 두는 경우도 같다(Q94).
                collected.oddities.append(Oddity(path: path, scope: scope, problem: .contentRootOnly))
                continue
            } catch SafeFileError.system(ENOENT) {
                continue   // 나열과 읽기 사이에 지워졌다
            } catch IsolatedParserError.unavailable {
                // 파일 탓이 아니다 — 검사 실패 1건(8장).
                throw IsolatedParserError.unavailable
            } catch is IsolatedParserError {
                collected.oddities.append(Oddity(path: path, scope: scope, problem: .unparsable))
                continue
            } catch SafeFileError.ownerMismatch {
                collected.oddities.append(Oddity(path: path, scope: scope, problem: .wrongOwner))
                continue
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                complete = false
                continue
            }
            collected.items.append(parseItem(value, path: path, scope: scope, sha256: lowercaseHex(SHA256.hash(data: data))))
        }
        if complete { collected.seenFolders.insert(folder) } else { collected.partial = true }
    }

    /// launchd plist에서 판정에 쓰는 키만 읽는다. 타입이 다르면 없는 것으로 본다(launchd도 그 키를 무시한다).
    static func parseItem(_ value: ParsedValue, path: String, scope: Scope, sha256: String) -> Item {
        let arguments = value["ProgramArguments"]?.strings ?? []
        let program = value["Program"]?.string ?? arguments.first
        let keepAlive: Bool = switch value["KeepAlive"] {
        case .bool(let on): on
        case .object: true   // 조건부 KeepAlive도 다시 띄운다
        default: false
        }
        return Item(
            path: path, scope: scope, label: value["Label"]?.string, program: program, arguments: arguments,
            workingDirectory: value["WorkingDirectory"]?.string,
            environmentKeys: value["EnvironmentVariables"]?.object.map { Array($0.keys).sorted() } ?? [],
            runAtLoad: value["RunAtLoad"] == .bool(true), keepAlive: keepAlive, sha256: sha256
        )
    }
}
