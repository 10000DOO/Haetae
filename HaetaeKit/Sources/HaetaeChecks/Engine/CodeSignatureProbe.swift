import Foundation
import HaetaeShared

/// 실행 파일의 서명을 `/usr/bin/codesign`(별도 프로세스, 시간 상한)으로 본다(Q87). 경로는 plist 같은 공격자가 고른 값이라 데몬 안에서
/// 그 파일을 열지 않는다.
enum CodeSignatureProbe {
    struct Signature: Equatable, Sendable {
        /// Apple 자체 서명(`anchor apple` 요구사항을 실제로 검증 — 표시되는 Authority 글은 믿지 않는다).
        var isApple: Bool
        /// 서명돼 있다(ad-hoc 포함).
        var isSigned: Bool
        var isAdHoc: Bool
        /// `TeamIdentifier=` 값(표시값 — 바뀌었는지 보는 데만 쓴다). 없으면 nil.
        var teamID: String?
        /// Apple 검증(`--verify`)이 시간을 넘겼다 — `isApple`이 false여도 Apple이 아니라는 뜻이 아니다.
        var appleUnknown = false
    }

    static let timeout: Duration = .seconds(3)
    static let maxOutputBytes = 64 * 1024

    /// 서명을 읽지 못하면(없는 파일, 시간 초과, 읽을 수 없는 출력) nil. Apple 검증(`--verify`)만 시간을 넘기면 팀은 그대로 돌려주고
    /// `appleUnknown` — 큰 서명 파일로 검증을 붙잡아 팀 바뀜을 숨기지 못하게(WO-16 Q93 재리뷰 보안 L), 바쁠 때 Apple 항목을 사칭으로
    /// 몰지 않게(Q60 리뷰).
    static func inspect(_ path: String, runner: CommandRunner) async -> Signature? {
        guard path.hasPrefix("/"),
              let display = try? await runner.run("/usr/bin/codesign", ["-dvv", path], timeout: timeout, maxBytes: maxOutputBytes),
              !display.timedOut, !display.terminatedBySignal, !display.truncated else { return nil }
        // codesign -d는 정보를 stderr에 쓴다.
        let text = String(decoding: display.stderr + display.stdout, as: UTF8.self)
        guard var signature = parse(text) else { return nil }
        if signature.isSigned {
            let verify = try? await runner.run(
                "/usr/bin/codesign", ["--verify", "--strict", "-R=anchor apple", path], timeout: timeout, maxBytes: maxOutputBytes
            )
            if let verify, !verify.timedOut, !verify.terminatedBySignal {
                signature.isApple = verify.exitCode == 0
            } else {
                signature.appleUnknown = true
            }
        }
        return signature
    }

    /// `codesign -dvv` 출력. "code object is not signed at all"이면 서명 없음. `Identifier=` 줄이 없으면 읽지 못한 것(nil).
    static func parse(_ text: String) -> Signature? {
        if text.contains("code object is not signed at all") {
            return Signature(isApple: false, isSigned: false, isAdHoc: false, teamID: nil)
        }
        let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        guard lines.contains(where: { $0.hasPrefix("Identifier=") }) else { return nil }
        let team = lines.first { $0.hasPrefix("TeamIdentifier=") }.map { String($0.dropFirst("TeamIdentifier=".count)) }
        return Signature(
            isApple: false, isSigned: true, isAdHoc: lines.contains("Signature=adhoc"),
            teamID: team.flatMap { $0 == "not set" || $0.isEmpty ? nil : $0 }
        )
    }
}
