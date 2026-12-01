import CryptoKit
import Foundation
import HaetaeShared
import Synchronization

public enum SafeFileError: Error, Equatable {
    /// 절대 경로가 아니거나 NUL이 들어 있다.
    case invalidPath
    /// 경로의 어느 성분이 심볼릭 링크다. `/etc`·`/var`·`/tmp`도 링크라서 `/private/…`로 적어야 한다.
    case symlink
    /// FIFO, 장치, 디렉터리 등.
    case notRegularFile
    case ownerMismatch
    /// root 소유지만 그룹·기타가 쓸 수 있는 파일(`verifyRootFile` — 관리자 그룹 쓰기 등).
    case writableByOthers
    /// root로 읽을 파일의 폴더가 root 소유가 아니거나, group·other가 쓸 수 있거나, 사용자가 붙인 볼륨에 있다.
    case untrustedDirectory
    /// root만 읽을 수 있는 파일이라 내용을 돌려주지 않는다. `metadata`를 쓴다(D25).
    case rootOnly
    case tooLarge
    /// 그 밖의 실패. 값은 errno — 파일이 없으면 `ENOENT`, 그 사용자가 못 읽으면 `EACCES`,
    /// 내려받지 않은 iCloud 파일이면 `EDEADLK`, 멈춘 읽기가 쌓였으면 `EAGAIN`.
    case system(Int32)
}

/// 폴더 안 항목 하나. 링크는 따라가지 않은 그대로다(`lstat`과 같다).
public struct DirectoryEntry: Sendable, Equatable {
    public enum Kind: Sendable, Equatable {
        case file, directory, symlink, other
    }

    public let name: String
    public let kind: Kind
    public let owner: uid_t
    /// 권한 비트(`st_mode & 0o7777`).
    public let permissions: UInt16
    public let size: Int64
    public let modified: Date
    /// Finder에서 숨긴 항목(`UF_HIDDEN`) — WO-18이 쓴다.
    public let hidden: Bool
    /// 항목이 있는 볼륨(`st_dev`) — 폴더와 다르면 그 자리에 다른 볼륨이 붙어 있다(WO-39가 쓴다).
    public let device: Int32

    public init(name: String, kind: Kind, owner: uid_t, permissions: UInt16, size: Int64, modified: Date, hidden: Bool = false, device: Int32 = 0) {
        self.name = name
        self.kind = kind
        self.owner = owner
        self.permissions = permissions
        self.size = size
        self.modified = modified
        self.hidden = hidden
        self.device = device
    }
}

public struct DirectoryListing: Sendable, Equatable {
    /// 이름순. 잘렸으면(`truncated`) 파일 시스템이 내준 앞의 `maxEntries`개를 이름순으로 정렬한 것이다 — 이름순 앞의 N개가 아니다.
    public let entries: [DirectoryEntry]
    /// 상한을 넘어 다 담지 못했다 — 공격자가 항목을 수만 개 만들어 검사를 붙잡을 수 있어 상한을 둔다. 검사는 이것을 Finding으로 남긴다.
    public let truncated: Bool
}

public struct FileMetadata: Sendable, Equatable {
    /// 소문자 hex 64자.
    public let sha256: String
    public let size: Int64
    public let modified: Date
}

/// root 데몬이 파일을 읽는 통로(D25). 링크·FIFO·남의 파일로 root 전용 파일을 빼내거나 데몬을 멈추게 하는 것을 막는다.
public struct SafeFileReader: Sendable {
    public init() {}

    /// `user` 권한으로 열어서, `user`가 소유한 일반 파일이고 `maxBytes` 이하일 때만 내용을 돌려준다.
    /// 링크 수는 보지 않는다 — 아무 사용자나 남의 파일에 하드링크를 걸어 링크 수를 올릴 수 있다(Q43·Q46).
    /// 남의 파일에 건 하드링크는 소유자 확인과 사용자 권한이 막고, 자기 파일에 건 것은 읽어도 해가 없다.
    ///
    /// 시스템 파일은 `UserRecord.root`로 읽는다. 이때는 root만 쓸 수 있는 폴더 안의 root 소유 파일만 받는다.
    /// 누구나 읽을 수 있는 파일만 내용을 돌려준다. 그 결과는 모든 사용자에게 가기 때문이다(D29, T1).
    ///
    /// 데몬이 root가 아니면(테스트) 권한을 바꾸지 않고 자기 권한으로 읽는다 — 낮출 권한이 없으니 더 읽게 되지도 않는다.
    ///
    /// `acceptRootOwned`면 사용자 읽기에서 root 소유 파일도 받는다(설치 프로그램이 사용자 폴더에 둔 root 소유 plist — Q94). 여전히 그
    /// 사용자 권한으로 열므로 그 사용자가 읽을 수 있는 것만 읽는다.
    /// - Throws: `SafeFileError`. 취소되면 읽기가 커널에서 멈춰 있어도 바로 `CancellationError`.
    public func read(path: String, asUser user: UserRecord, maxBytes: Int, acceptRootOwned: Bool = false) async throws -> Data {
        try validate(path)
        precondition(maxBytes >= 0, "maxBytes는 0 이상")
        return try await onDedicatedThread(limitedTo: user.uid == 0 ? nil : user.uid) {
            try readAs(user, path: path, maxBytes: maxBytes, acceptRootOwned: acceptRootOwned)
        }
    }

    /// root만 읽을 수 있는 시스템 파일의 내용을 돌려준다 — D25 예외(Q93 1번: root 홈의 로그인 훅 설정). 열기 조건은 `UserRecord.root`로
    /// 읽을 때와 같지만 "누구나 읽기"를 요구하지 않는다. 결과가 모든 사용자에게 갈 수 있으니 부르는 쪽은 필요한 값만 꺼내고 나머지는 버린다
    /// (해석 프로세스는 파일 전체를 본다 — `autoLoginUser` 등). 예외가 다른 검사로 번지지 않게 모듈 안에서만, 허용한 경로만 읽는다.
    /// - Throws: `SafeFileError`(허용하지 않은 경로는 `.rootOnly`). 취소되면 `CancellationError`.
    func readRootOnly(path: String, maxBytes: Int) async throws -> Data {
        guard Self.rootOnlyReadable.contains(path) else { throw SafeFileError.rootOnly }
        try validate(path)
        precondition(maxBytes >= 0, "maxBytes는 0 이상")
        return try await onDedicatedThread(limitedTo: nil) { try readAs(.root, path: path, maxBytes: maxBytes, allowRootOnly: true, acceptRootOwned: false) }
    }

    /// `readRootOnly`가 읽어도 되는 파일(Q93). 늘리려면 9장에서 정한다.
    static let rootOnlyReadable: Set<String> = ["/private/var/root/Library/Preferences/com.apple.loginwindow.plist"]

    /// root 전용 파일의 내용 대신 해시·크기·수정 시각만 돌려준다. `UserRecord.root`로 읽을 때와 같은 조건만 받는다.
    /// - Throws: `SafeFileError`. 취소되면 `CancellationError`.
    public func metadata(path: String, maxBytes: Int) async throws -> FileMetadata {
        try validate(path)
        precondition(maxBytes >= 0, "maxBytes는 0 이상")
        return try await onDedicatedThread(limitedTo: nil) {
            let (fd, info) = try openRootFile(path)
            defer { close(fd) }
            guard info.st_size <= maxBytes else { throw SafeFileError.tooLarge }
            var hasher = SHA256()
            var total = 0
            try readChunks(fd) {
                total += $0.count
                if total > maxBytes { throw SafeFileError.tooLarge }
                hasher.update(data: $0)
            }
            return FileMetadata(
                sha256: lowercaseHex(hasher.finalize()),
                // 읽는 사이 파일이 바뀌어도 해시와 크기가 같은 내용을 가리키게 한다.
                size: Int64(total),
                modified: Date(timeIntervalSince1970: TimeInterval(info.st_mtimespec.tv_sec))
            )
        }
    }

    /// root만 쓸 수 있는 폴더 안의 root 소유 일반 파일인지 본다(내용은 읽지 않는다 — `read(asUser: .root)`와 같은 열기 규칙).
    /// root가 그 파일을 다른 프로그램(`codesign` 등)에 넘기기 전에 쓴다 — 같은 사용자 공격자가 바꿀 수 있는 파일·FIFO·링크를 root
    /// 도구가 해석하지 않게(WO-16 2단계 두 리뷰 M). 결과는 모든 사용자에게 갈 수 있어 누구나 읽을 수 있는 파일만 받는다(`read`와 같은 이유,
    /// D29). 그 프로그램은 경로를 다시 찾지만 위 폴더는 바로 위만 본다(Q92 1번) — 더 위를 바꿀 수 있는 관리자 그룹(`/Applications`)
    /// 공격자는 이미 그 실행 파일을 바꿔 root로 돌릴 수 있어 새로 얻는 것이 없고, 전부 보면 업체 데몬 대부분의 서명을 못 본다.
    /// - Throws: `SafeFileError`. 취소되면 `CancellationError`.
    public func verifyRootFile(path: String) async throws {
        try validate(path)
        try await onDedicatedThread(limitedTo: nil) {
            let (fd, info) = try openRootFile(path)
            close(fd)
            guard info.st_mode & S_IROTH != 0 else { throw SafeFileError.rootOnly }
            // 파일 자체를 그룹(`admin` 등)이 쓸 수 있으면 root 소유여도 바꿀 수 있다(Q60 리뷰 실측: `root:admin 775` 데몬 실행 파일).
            guard info.st_mode & (S_IWGRP | S_IWOTH) == 0 else { throw SafeFileError.writableByOthers }
        }
    }

    /// 폴더 바로 아래 항목을 나열한다(Q44). 열기 규칙은 `read`와 같다 — 경로 어디에든 링크가 있으면 `.symlink`.
    /// 사용자 폴더는 여는 것부터 나열이 끝날 때까지 `user` 권한으로 돈다(그 사용자가 볼 수 있는 것만 보인다).
    /// `UserRecord.root`면 root만 쓸 수 있는 폴더(주인 root 또는 `daemon` — Q45, 그룹·기타 쓰기 없음, 사용자가 붙인 볼륨 아님) 중
    /// 누구나 들어갈 수 있는 폴더만 받는다 — 결과는 모든 사용자에게 갈 수 있어(D29, T1) root만 볼 수 있는 폴더는 `.rootOnly`(`read`와 같은 이유).
    /// 항목은 열지 않고 `fstatat(AT_SYMLINK_NOFOLLOW)`로만 본다 — 링크는 링크로 보고 FIFO를 열지 않는다. 항목이 마운트 지점이면
    /// 그 볼륨에 묻게 되어 멈춘 마운트에서는 멈출 수 있다(사용자별 스레드 상한이 막는다, WO-9 한계).
    /// - Throws: `SafeFileError`. 폴더가 아니면 `.system(ENOTDIR)`. 취소되면 `CancellationError`.
    public func list(directory path: String, asUser user: UserRecord, maxEntries: Int) async throws -> DirectoryListing {
        try validate(path)
        precondition(maxEntries >= 0, "maxEntries는 0 이상")
        return try await onDedicatedThread(limitedTo: user.uid == 0 ? nil : user.uid) { try listAs(user, path: path, maxEntries: maxEntries) }
    }

    private func validate(_ path: String) throws {
        // NUL 뒤는 C 문자열에서 잘려 다른 경로가 열린다.
        guard path.hasPrefix("/"), !path.contains("\0") else { throw SafeFileError.invalidPath }
    }
}

/// `KAUTH_UID_NONE`·`KAUTH_GID_NONE`(sys/kauth.h). 식이 든 매크로라 Swift로 들어오지 않는다.
private let kauthNone: UInt32 = ~0 - 100

/// 사용자별로 동시에 도는 스레드 수. 커널에서 멈춘 채 버려진 스레드도 센다. 쌓여서 프로세스의 스레드 한도에 닿으면
/// `Thread.start()`가 아무 말 없이 블록을 실행하지 않아, 데몬의 다른 일까지 멈춘다.
/// 사용자별로 세는 것은 한 사용자가 자기 폴더의 멈춘 마운트로 다른 사용자의 읽기를 막지 못하게 하려는 것이다.
/// root 전용 폴더 읽기는 세지 않는다.
private let userThreads = Mutex<[uid_t: Int]>([:])
private let maxUserThreads = 8
/// 모든 읽기 스레드의 마지막 상한. 정상이면 닿지 않는다 — root 읽기도 사용자 영역을 지나는 경로를 받으면 멈출 수 있다.
private let allThreads = Atomic<Int>(0)
private let maxAllThreads = 64

/// 한 번 쓰고 끝나는 스레드에서 `body`를 돌린다. 권한은 스레드 단위로 바뀌는데, 동시성 풀 스레드에서 바꾸면
/// 되돌리지 못했을 때 다른 작업이 그 권한으로 돈다. 이 스레드는 바뀐 권한과 함께 사라진다.
/// 파일 읽기가 커널에서 멈춰도(멈춘 네트워크 볼륨 등) 취소되면 스레드를 버리고 바로 돌아온다.
/// - Parameter uid: 사용자가 고를 수 있는 경로면 그 사용자. 그 사용자 몫이 동시에 `maxUserThreads`개를 넘으면 `.system(EAGAIN)`.
func onDedicatedThread<T: Sendable>(limitedTo uid: uid_t?, _ body: @escaping @Sendable () throws -> T) async throws -> T {
    try Task.checkCancellation()
    guard allThreads.add(1, ordering: .relaxed).newValue <= maxAllThreads else {
        allThreads.subtract(1, ordering: .relaxed)
        throw SafeFileError.system(EAGAIN)
    }
    if let uid {
        let admitted = userThreads.withLock { counts in
            guard counts[uid, default: 0] < maxUserThreads else { return false }
            counts[uid, default: 0] += 1
            return true
        }
        guard admitted else {
            allThreads.subtract(1, ordering: .relaxed)
            throw SafeFileError.system(EAGAIN)
        }
    }
    let release: @Sendable () -> Void = {
        if let uid {
            userThreads.withLock { counts in
                let left = counts[uid, default: 1] - 1
                counts[uid] = left > 0 ? left : nil
            }
        }
        allThreads.subtract(1, ordering: .relaxed)
    }
    let slot = ContinuationSlot<T>()
    return try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { continuation in
            slot.store(continuation)
            // 이미 취소된 채 들어왔으면 onCancel이 slot을 비우기 전에 돌았을 수 있다. 스레드는 띄우지 않는다.
            if Task.isCancelled {
                release()
                slot.take()?.resume(throwing: CancellationError())
                return
            }
            Thread {
                // 내려받지 않은 iCloud 파일은 내려받기를 기다리지 않고 바로 EDEADLK로 실패하게 한다.
                _ = setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD, IOPOL_MATERIALIZE_DATALESS_FILES_OFF)
                let result = Result { try body() }
                release()
                slot.take()?.resume(with: result)
            }.start()
        }
    } onCancel: {
        slot.take()?.resume(throwing: CancellationError())
    }
}

/// 여러 쪽(스레드·답·타임아웃·취소) 중 먼저 온 쪽만 continuation을 깨운다.
final class ContinuationSlot<T: Sendable>: Sendable {
    private let state = Mutex<CheckedContinuation<T, any Error>?>(nil)

    func store(_ continuation: CheckedContinuation<T, any Error>) {
        state.withLock { $0 = continuation }
    }

    func take() -> CheckedContinuation<T, any Error>? {
        state.withLock { $0.take() }
    }
}

private func listAs(_ user: UserRecord, path: String, maxEntries: Int) throws -> DirectoryListing {
    if user.uid == 0 {
        let dir = try openRootDirectory(path)
        var info = stat()
        guard unsafe fstat(dir, &info) == 0 else {
            let code = errno
            close(dir)
            throw SafeFileError.system(code)
        }
        guard info.st_mode & (S_IROTH | S_IXOTH) == (S_IROTH | S_IXOTH) else {
            close(dir)
            throw SafeFileError.rootOnly
        }
        return try enumerate(dir, maxEntries: maxEntries)
    }
    // 나열과 항목 stat까지 그 사용자 권한으로 — 그 사용자가 들어갈 수 없는 폴더의 항목 정보가 보이지 않게(WO-16 1단계 두 리뷰 L).
    return try withUserCredentials(user) {
        let dir = unsafe open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC)
        guard dir >= 0 else { throw openError(errno) }
        return try enumerate(dir, maxEntries: maxEntries)
    }
}

/// 열린 폴더 fd를 나열한다. fd는 이 함수가 닫는다.
private func enumerate(_ dir: Int32, maxEntries: Int) throws -> DirectoryListing {
    // `closedir`가 fd도 닫는다.
    guard let stream = unsafe fdopendir(dir) else {
        let code = errno
        close(dir)
        throw SafeFileError.system(code)
    }
    defer { unsafe closedir(stream) }
    var entries: [DirectoryEntry] = []
    var truncated = false
    while true {
        errno = 0
        guard let raw = unsafe readdir(stream) else {
            if errno != 0 { throw SafeFileError.system(errno) }
            break
        }
        let length = Int(unsafe raw.pointee.d_namlen)
        let name = unsafe withUnsafeBytes(of: raw.pointee.d_name) { unsafe String(decoding: $0.prefix(length), as: UTF8.self) }
        guard name != ".", name != ".." else { continue }
        guard entries.count < maxEntries else {
            truncated = true
            break
        }
        // 항목을 열지 않는다 — FIFO를 열지 않고 링크는 링크로 본다. 이름은 원래 바이트 그대로 넘긴다(UTF-8이 아닌 이름이 바뀌지 않게).
        var info = stat()
        let status = unsafe withUnsafePointer(to: &raw.pointee.d_name) { name in
            unsafe name.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: raw.pointee.d_name)) { cName in
                unsafe fstatat(dirfd(stream), cName, &info, AT_SYMLINK_NOFOLLOW)
            }
        }
        guard status == 0 else {
            // 나열과 stat 사이에 지워진 항목은 건너뛴다.
            if errno == ENOENT { continue }
            throw SafeFileError.system(errno)
        }
        let kind: DirectoryEntry.Kind = switch info.st_mode & S_IFMT {
        case S_IFREG: .file
        case S_IFDIR: .directory
        case S_IFLNK: .symlink
        default: .other
        }
        entries.append(DirectoryEntry(
            name: name, kind: kind, owner: info.st_uid, permissions: UInt16(info.st_mode & 0o7777), size: Int64(info.st_size),
            modified: Date(timeIntervalSince1970: TimeInterval(info.st_mtimespec.tv_sec)), hidden: info.st_flags & UInt32(UF_HIDDEN) != 0,
            device: info.st_dev
        ))
    }
    return DirectoryListing(entries: entries.sorted { $0.name < $1.name }, truncated: truncated)
}

private func readAs(_ user: UserRecord, path: String, maxBytes: Int, allowRootOnly: Bool = false, acceptRootOwned: Bool) throws -> Data {
    let (fd, info) = try user.uid == 0 ? openRootFile(path) : openUserFile(path, as: user, acceptRootOwned: acceptRootOwned)
    defer { close(fd) }
    // 폴더가 닫혀 있어 남이 못 읽는 파일(`/private/var/root` 안의 644 등)은 여기서 걸러지지 않는다.
    guard user.uid != 0 || allowRootOnly || info.st_mode & S_IROTH != 0 else { throw SafeFileError.rootOnly }
    guard info.st_size <= maxBytes else { throw SafeFileError.tooLarge }

    // fstat 뒤에 파일이 커질 수 있어 읽으면서도 센다.
    var data = Data()
    try readChunks(fd) {
        data.append(contentsOf: $0)
        if data.count > maxBytes { throw SafeFileError.tooLarge }
    }
    return data
}

/// 이 스레드를 그 사용자 권한으로 바꾼 채 `body`를 돌린다(전용 스레드에서만 — `onDedicatedThread`). 데몬이 root가 아니면(테스트)
/// 바꾸지 않는다 — 낮출 권한이 없으니 더 보게 되지도 않는다.
// Apple이 권하지 않는 API지만, 커널이 그 사용자가 못 들어가는 경로를 막아 주는 한 겹을 위해 쓴다(D25, Q41).
@diagnose(DeprecatedDeclaration, as: ignored)
private func withUserCredentials<T>(_ user: UserRecord, _ body: () throws -> T) throws -> T {
    let switched = geteuid() == 0
    if switched {
        guard pthread_setugid_np(user.uid, user.gid) == 0 else { throw SafeFileError.system(errno) }
    }
    // 되돌리기에 실패해도 이 스레드는 곧 끝나므로 다른 작업에 번지지 않는다.
    defer { if switched { pthread_setugid_np(kauthNone, kauthNone) } }
    if switched {
        // 호출이 성공을 돌려주고도 바꾸지 않았다면 root로 돌게 된다. 실제로 바뀌었는지 본다.
        var uid = uid_t(), gid = gid_t()
        guard unsafe pthread_getugid_np(&uid, &gid) == 0, uid == user.uid, gid == user.gid else { throw SafeFileError.system(EPERM) }
    }
    return try body()
}

/// 그 사용자 권한으로 연다. 권한은 여는 동안만 바꾼다 — 열린 fd로 읽을 때는 권한을 다시 보지 않는다.
private func openUserFile(_ path: String, as user: UserRecord, acceptRootOwned: Bool = false) throws -> (fd: Int32, info: stat) {
    try withUserCredentials(user) {
        let fd = unsafe open(path, O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw openError(errno) }
        let info = try regularFileInfo(fd)
        guard info.st_uid == user.uid || acceptRootOwned && info.st_uid == 0 else { close(fd); throw SafeFileError.ownerMismatch }
        return (fd, info)
    }
}

/// root만 쓸 수 있는 폴더를 연다. 링크는 경로 어디에서도 따라가지 않는다.
private func openRootDirectory(_ path: String) throws -> Int32 {
    let dir = unsafe open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
    guard dir >= 0 else { throw openError(errno) }
    do {
        try requireTrustedDirectory(dir)
    } catch {
        close(dir)
        throw error
    }
    return dir
}

/// root 읽기의 폴더 주인. `daemon`(uid 1)은 `at` 작업 폴더(`/private/var/at/jobs`, `daemon:wheel 755`)의 주인이다(Q45) — 시스템 계정이라
/// 같은 사용자 권한의 공격자가 쓸 수 없다.
private let trustedDirectoryOwners: Set<uid_t> = [0, 1]

/// root 읽기·나열이 받는 폴더: 주인이 root·`daemon`, 그룹·기타 쓰기 없음, 사용자가 붙인 볼륨이 아님. 폴더 ACL은 보지 않는다.
private func requireTrustedDirectory(_ dir: Int32) throws {
    var dirInfo = stat()
    guard unsafe fstat(dir, &dirInfo) == 0 else { throw SafeFileError.system(errno) }
    guard trustedDirectoryOwners.contains(dirInfo.st_uid), dirInfo.st_mode & (S_IWGRP | S_IWOTH) == 0 else { throw SafeFileError.untrustedDirectory }
    // 사용자가 붙인 볼륨(DMG·USB·FSKit)은 소유자를 무시하게 마운트할 수 있어, root에게 모든 파일이 root 소유로 보일 수 있다.
    var volume = statfs()
    guard unsafe fstatfs(dir, &volume) == 0 else { throw SafeFileError.system(errno) }
    guard volume.f_owner == 0, volume.f_flags & UInt32(MNT_IGNORE_OWNERSHIP) == 0 else { throw SafeFileError.untrustedDirectory }
}

/// root로 열되, root만 쓸 수 있는 폴더 안의 root 소유 일반 파일만 받는다.
private func openRootFile(_ path: String) throws -> (fd: Int32, info: stat) {
    // 결합 문자가 붙은 "/"를 놓치지 않게 바이트로 자른다. validate()가 "/"로 시작함을 보장한다.
    let bytes = path.utf8
    guard let slash = bytes.lastIndex(of: UInt8(ascii: "/")) else { throw SafeFileError.invalidPath }
    let parent = slash == bytes.startIndex ? "/" : String(decoding: bytes[..<slash], as: UTF8.self)
    let name = String(decoding: bytes[bytes.index(after: slash)...], as: UTF8.self)

    let dir = try openRootDirectory(parent)
    defer { close(dir) }

    // 확인한 그 폴더를 기준으로 연다. 사이에 경로가 바뀌어도 다른 폴더의 파일을 열지 않는다.
    // `name`이 ".."이어도 디렉터리라서 아래에서 거부된다.
    let fd = unsafe openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { throw openError(errno) }
    let info = try regularFileInfo(fd)
    guard info.st_uid == 0 else { close(fd); throw SafeFileError.ownerMismatch }
    return (fd, info)
}

/// O_NOFOLLOW(_ANY)가 링크를 만나면 ELOOP다.
private func openError(_ code: Int32) -> SafeFileError {
    code == ELOOP ? .symlink : .system(code)
}

/// 일반 파일이 아니면 fd를 닫고 throw한다. O_NONBLOCK으로 열어 두면 쓰는 쪽이 없는 FIFO도 여기까지 멈추지 않고 온다.
private func regularFileInfo(_ fd: Int32) throws -> stat {
    var info = stat()
    guard unsafe fstat(fd, &info) == 0 else {
        let code = errno
        close(fd)
        throw SafeFileError.system(code)
    }
    guard info.st_mode & S_IFMT == S_IFREG else {
        close(fd)
        throw SafeFileError.notRegularFile
    }
    return info
}

func readChunks(_ fd: Int32, _ body: (ArraySlice<UInt8>) throws -> Void) throws {
    var chunk = [UInt8](repeating: 0, count: 65_536)
    while true {
        let (count, code) = chunk.withUnsafeMutableBytes {
            let count = unsafe read(fd, $0.baseAddress, $0.count)
            return (count, errno)
        }
        if count > 0 {
            try body(chunk[..<count])
        } else if count == 0 {
            return
        } else if code != EINTR {
            throw SafeFileError.system(code)
        }
    }
}
