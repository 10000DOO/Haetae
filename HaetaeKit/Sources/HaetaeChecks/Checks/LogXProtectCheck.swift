import Foundation
import HaetaeShared

/// 검사 ① 시스템 로그 — XProtect Remediator 결과(WO-17, 3-5 ①, 연구 문서 B3). 스캔이 하루 한 번쯤이라 늘 최근 24시간을 읽고, 그보다 오래
/// 검사하지 못했으면 마지막 성공 시각부터 읽는다(최대 7일 — D6·T14). 같은 사건은 창 안에 있는 동안 같은 지문으로 보이고, 빠지면
/// 해결로 간다(기준값 없음).
///
/// 서브시스템 이름은 아무 프로세스나 쓸 수 있어(T15) predicate에 SIP가 지키는 XProtect.app 실행 파일 경로를 넣고 줄마다 다시 본다 — 가짜
/// 줄이 출력 상한을 채우지 못하게(보안 리뷰 M1). 탐지 때 모양은 이 맥에서 보지 못했다 — `caused_by`가 비지 않았거나 상태가 위협·치료를
/// 말하면 높음, 처음 보는 상태는 중간(3-5 ① "탐지 1건 이상 높음"에 가깝게 — 알림이 가도록, 설계 리뷰 L7).
public struct LogXProtectCheck: SecurityCheck {
    public let id = "log.xprotect"
    public let timeout: Duration = .seconds(15)
    public let needsBaseline = false
    public let baselineVersion = 1

    public init() {}

    public func run(_ ctx: CheckContext) async throws -> CheckResult {
        let now = Date()
        let args = ["show", "--style", "ndjson", "--info", "--start", "@\(Int(Self.windowStart(since: ctx.since, now: now).timeIntervalSince1970))", "--predicate", Self.predicate]
        guard let output = try? await ctx.runner.run("/usr/bin/log", args, timeout: Self.queryTimeout, maxBytes: Self.maxOutputBytes) else {
            return CheckResult(findings: [], partial: true)
        }
        if output.truncated {
            let finding = Finding(checkID: id, title: "XProtect 로그가 너무 많아 다 읽지 못함",
                                  evidence: "출력 상한(\(Self.maxOutputBytes / 1_000_000)MB)을 넘었습니다 — XProtect만 남길 수 있는 기록이라 드문 일입니다.", ruleLevel: .medium,
                                  fingerprint: Fingerprint.make(checkID: id, subject: "overflow", contentHash: ""), observedAt: now)
            return CheckResult(findings: [finding], partial: true)
        }
        guard output.succeeded else { return CheckResult(findings: [], partial: true) }
        return CheckResult(findings: Self.evaluate(Self.parse(output.stdout), callerHome: ctx.user?.home, checkID: id, now: now))
    }

    static let pluginFolder = "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/"
    static let predicate = #"processImagePath BEGINSWITH "\#(pluginFolder)" AND subsystem == "com.apple.XProtectFramework.PluginAPI" AND category == "XPEvent.structured""#
    /// 이 맥에서 본 정상 결과(WO-17 실측 — 7일 52건이 모두 이 둘).
    static let knownClean: Set<String> = ["NoThreatDetected", "Success"]
    static let maxOutputBytes = 5_000_000
    static let queryTimeout: Duration = .seconds(10)
    static let longestWindow: TimeInterval = 7 * 86_400

    static func windowStart(since: Date?, now: Date) -> Date {
        let day = now.addingTimeInterval(-86_400)
        return max(min(since ?? day, day), now.addingTimeInterval(-longestWindow))
    }

    struct Event: Equatable, Sendable {
        var plugin: String
        /// 로그 시각 원문 — 지문에 쓴다(같은 사건은 창 안에서 같은 지문).
        var timestamp: String
        var status: String
        var code: Int?
        /// `caused_by` 항목(경로면 경로).
        var causes: [String]
        /// `caused_by` 항목 수 — 위협인지는 이것으로 본다(빈 객체 `[{}]`도 항목이다, 보안 재리뷰 의견).
        var causeCount: Int
    }

    static func parse(_ output: Data) -> [Event] {
        let decoder = JSONDecoder()
        var events: [Event] = []
        for line in output.split(separator: UInt8(ascii: "\n")) where line.first == UInt8(ascii: "{") {
            guard let row = try? decoder.decode(LogAuthCheck.Line.self, from: Data(line)),
                  let image = row.processImagePath, image.hasPrefix(pluginFolder), !image.dropFirst(pluginFolder.count).contains("/"),
                  let message = row.eventMessage, let timestamp = row.timestamp,
                  let object = (try? JSONSerialization.jsonObject(with: Data(message.utf8))) as? [String: Any] else { continue }
            // 구조가 있는 값(`{"path": …}`)도 안의 글을 하나씩 꺼낸다 — 통째로 글로 바꾸면 경로가 가려지지 않는다(보안 재리뷰 L-c).
            let causeItems = object["caused_by"] as? [Any] ?? []
            let causes = strings(in: causeItems).prefix(10).map { String($0.split(whereSeparator: \.isNewline).joined(separator: " ").prefix(300)) }
            var plugin = String(image.dropFirst(pluginFolder.count))
            if plugin.hasPrefix("XProtectRemediator") { plugin.removeFirst("XProtectRemediator".count) }
            events.append(Event(plugin: plugin, timestamp: String(timestamp.prefix(40)), status: String((object["status_message"] as? String ?? "(없음)").prefix(100)),
                                code: object["status_code"] as? Int, causes: causes, causeCount: causeItems.count))
        }
        return events
    }

    static func strings(in value: Any) -> [String] {
        switch value {
        case let text as String: [text]
        case let list as [Any]: list.flatMap(strings)
        case let object as [String: Any]: object.keys.sorted().flatMap { strings(in: object[$0] ?? "") }
        default: [String(describing: value)]
        }
    }

    static func evaluate(_ events: [Event], callerHome: String?, checkID: String, now: Date) -> [Finding] {
        var findings: [String: Finding] = [:]
        for event in events {
            let status = event.status.lowercased()
            let threat = event.causeCount > 0 || (status.contains("threat") && !status.hasPrefix("nothreat")) || status.contains("remediat")
            let level: RiskLevel
            let title: String
            if threat {
                (level, title) = (.high, "XProtect가 악성코드를 찾음: \(event.plugin)")
            } else if !knownClean.contains(event.status) {
                (level, title) = (.medium, "XProtect가 처음 보는 결과를 남김: \(event.plugin)")
            } else {
                continue
            }
            var evidence = ["검사기: XProtectRemediator\(event.plugin)", "시각: \(event.timestamp)", "결과: \(event.status) (\(event.code.map(String.init) ?? "?"))"]
            // 원인이 다른 사용자 폴더면 가린다(Q99, D29 — 보안 리뷰 L2).
            evidence += event.causes.map { "원인: " + ($0.hasPrefix("/") ? LogAuthCheck.displayPath($0, callerHome: callerHome) : $0) }
            let finding = Finding(checkID: checkID, title: title, evidence: evidence.joined(separator: "\n"), ruleLevel: level,
                                  fingerprint: Fingerprint.make(checkID: checkID, subject: "xprotect:\(event.plugin)", contentHash: event.timestamp), observedAt: now)
            findings[finding.fingerprint] = finding
        }
        return findings.values.sorted { $0.fingerprint < $1.fingerprint }
    }
}
