import Darwin
import Foundation

// MARK: - Version

private func currentVersion() -> String {
    guard let value = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString")
        as? String,
        !value.isEmpty
    else {
        fputs("lop: no version found; rebuild with 'make' to embed Info.plist\n", stderr)
        exit(failureExitCode)
    }
    return value
}

// MARK: - Constants

private let pidPathInfoMaxSize = Int(4 * MAXPATHLEN)

private let ipv4ByteCount = MemoryLayout<in_addr>.size
private let ipv6ByteCount = MemoryLayout<in6_addr>.size
private let ipv4MappedPrefixLength = ipv6ByteCount - ipv4ByteCount
private let ipv4MappedPrefix: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]

private let returnNilForUnknownAccount: Int32 = 1
private let rootUserId: uid_t = 0

private let successExitCode: Int32 = 0
private let failureExitCode: Int32 = 1
private let usageErrorExitCode: Int32 = 2

private let AF_INET_VALUE = Int32(AF_INET)
private let AF_INET6_VALUE = Int32(AF_INET6)
private let IPPROTO_TCP_VALUE = Int32(IPPROTO_TCP)
private let IPPROTO_UDP_VALUE = Int32(IPPROTO_UDP)

private let TSI_S_CLOSED_VALUE = Int32(TSI_S_CLOSED)
private let TSI_S_LISTEN_VALUE = Int32(TSI_S_LISTEN)
private let TSI_S_SYN_SENT_VALUE = Int32(TSI_S_SYN_SENT)
private let TSI_S_SYN_RECEIVED_VALUE = Int32(TSI_S_SYN_RECEIVED)
private let TSI_S_ESTABLISHED_VALUE = Int32(TSI_S_ESTABLISHED)
private let TSI_S_CLOSE_WAIT_VALUE = Int32(TSI_S__CLOSE_WAIT)
private let TSI_S_FIN_WAIT_1_VALUE = Int32(TSI_S_FIN_WAIT_1)
private let TSI_S_CLOSING_VALUE = Int32(TSI_S_CLOSING)
private let TSI_S_LAST_ACK_VALUE = Int32(TSI_S_LAST_ACK)
private let TSI_S_FIN_WAIT_2_VALUE = Int32(TSI_S_FIN_WAIT_2)
private let TSI_S_TIME_WAIT_VALUE = Int32(TSI_S_TIME_WAIT)
private let TSI_S_RESERVED_VALUE = Int32(TSI_S_RESERVED)

// MARK: - Model

private enum IpVer: Int, Hashable {
    case v4
    case v6

    var label: String {
        switch self {
        case .v4: return "IPv4"
        case .v6: return "IPv6"
        }
    }
}

private enum Transport: Int, Hashable {
    case tcp
    case udp

    var label: String {
        switch self {
        case .tcp: return "TCP"
        case .udp: return "UDP"
        }
    }
}

private enum TcpState: Equatable {
    case closed
    case listen
    case synSent
    case synReceived
    case established
    case closeWait
    case finWait1
    case closing
    case lastAck
    case finWait2
    case timeWait
    case reserved
    case unknown(Int32)

    init(_ raw: Int32) {
        switch raw {
        case TSI_S_CLOSED_VALUE: self = .closed
        case TSI_S_LISTEN_VALUE: self = .listen
        case TSI_S_SYN_SENT_VALUE: self = .synSent
        case TSI_S_SYN_RECEIVED_VALUE: self = .synReceived
        case TSI_S_ESTABLISHED_VALUE: self = .established
        case TSI_S_CLOSE_WAIT_VALUE: self = .closeWait
        case TSI_S_FIN_WAIT_1_VALUE: self = .finWait1
        case TSI_S_CLOSING_VALUE: self = .closing
        case TSI_S_LAST_ACK_VALUE: self = .lastAck
        case TSI_S_FIN_WAIT_2_VALUE: self = .finWait2
        case TSI_S_TIME_WAIT_VALUE: self = .timeWait
        case TSI_S_RESERVED_VALUE: self = .reserved
        default: self = .unknown(raw)
        }
    }

    var label: String {
        switch self {
        case .closed: return "CLOSED"
        case .listen: return "LISTEN"
        case .synSent: return "SYN_SENT"
        case .synReceived: return "SYN_RCVD"
        case .established: return "ESTABLISHED"
        case .closeWait: return "CLOSE_WAIT"
        case .finWait1: return "FIN_WAIT_1"
        case .closing: return "CLOSING"
        case .lastAck: return "LAST_ACK"
        case .finWait2: return "FIN_WAIT_2"
        case .timeWait: return "TIME_WAIT"
        case .reserved: return "RESERVED"
        case .unknown: return "UNKNOWN"
        }
    }

    var isActivePeer: Bool {
        switch self {
        case .synReceived, .established, .closeWait, .finWait1, .closing, .lastAck, .finWait2:
            return true
        case .closed, .listen, .synSent, .timeWait, .reserved, .unknown:
            return false
        }
    }
}

private struct IpAddr: Hashable {
    let version: IpVer
    let bytes: [UInt8]

    var isUnspecified: Bool {
        bytes.allSatisfy { $0 == 0 }
    }

    var mappedIPv4: [UInt8]? {
        guard version == .v6, bytes.count == ipv6ByteCount else { return nil }
        guard Array(bytes[0..<ipv4MappedPrefixLength]) == ipv4MappedPrefix else { return nil }
        return Array(bytes[ipv4MappedPrefixLength..<ipv6ByteCount])
    }
}

private extension IpAddr {
    init(ini: in_sockinfo, family: IpVer, foreign: Bool) {
        let v4 = (ini.insi_vflag & UInt8(INI_IPV4)) != 0
        let v6 = (ini.insi_vflag & UInt8(INI_IPV6)) != 0

        let version: IpVer
        if v4 && !v6 {
            version = .v4
        } else if v6 {
            version = .v6
        } else {
            version = family
        }

        switch version {
        case .v4:
            let address = foreign
                ? ini.insi_faddr.ina_46.i46a_addr4.s_addr
                : ini.insi_laddr.ina_46.i46a_addr4.s_addr
            self.init(version: .v4, bytes: withUnsafeBytes(of: address) { Array($0) })
        case .v6:
            let address = foreign ? ini.insi_faddr.ina_6 : ini.insi_laddr.ina_6
            self.init(version: .v6, bytes: withUnsafeBytes(of: address) { Array($0) })
        }
    }

    var text: String {
        switch version {
        case .v4:
            return Self.ipv4Text(bytes)
        case .v6:
            if let mapped = mappedIPv4 {
                return Self.ipv4Text(mapped)
            }
            return ipv6Text
        }
    }

    func endpoint(port: UInt16) -> String {
        if version == .v6, mappedIPv4 == nil {
            return "[\(text)]:\(port)"
        }
        return "\(text):\(port)"
    }

    private static func ipv4Text(_ bytes: [UInt8]) -> String {
        guard bytes.count == ipv4ByteCount else { return "0.0.0.0" }
        return bytes.map(String.init).joined(separator: ".")
    }

    private var ipv6Text: String {
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let text: String? = bytes.withUnsafeBytes { raw in
            buffer.withUnsafeMutableBufferPointer { out in
                guard let ptr = inet_ntop(
                    AF_INET6_VALUE,
                    raw.baseAddress,
                    out.baseAddress,
                    socklen_t(INET6_ADDRSTRLEN)
                ) else {
                    return nil
                }
                return String(cString: ptr)
            }
        }
        return text ?? "::"
    }
}

private struct ServiceKey: Hashable {
    let family: IpVer
    let transport: Transport
    let port: UInt16
}

private struct SeenKey: Hashable {
    let service: ServiceKey
    let pid: Int32
    let localAddress: IpAddr
}

private struct Socket {
    let pid: Int32
    let ppid: Int32
    let uid: UInt32
    let gid: UInt32
    let family: IpVer
    let transport: Transport
    let localAddr: IpAddr
    let localPort: UInt16
    let remoteAddr: IpAddr
    let remotePort: UInt16
    let state: TcpState?

    init?(
        fdinfo si: socket_fdinfo,
        pid: Int32,
        ppid: Int32,
        uid: UInt32,
        gid: UInt32
    ) {
        let family: IpVer
        switch si.psi.soi_family {
        case AF_INET_VALUE: family = .v4
        case AF_INET6_VALUE: family = .v6
        default: return nil
        }

        let transport: Transport
        switch si.psi.soi_protocol {
        case IPPROTO_TCP_VALUE: transport = .tcp
        case IPPROTO_UDP_VALUE: transport = .udp
        default: return nil
        }

        let kind = si.psi.soi_kind
        let ini: in_sockinfo
        var state: TcpState?

        if transport == .tcp && (kind == Int32(SOCKINFO_TCP) || kind == Int32(SOCKINFO_IN)) {
            let tcp = si.psi.soi_proto.pri_tcp
            ini = tcp.tcpsi_ini
            state = TcpState(tcp.tcpsi_state)
        } else if transport == .udp && kind == Int32(SOCKINFO_IN) {
            ini = si.psi.soi_proto.pri_in
        } else {
            return nil
        }

        self.pid = pid
        self.ppid = ppid
        self.uid = uid
        self.gid = gid
        self.family = family
        self.transport = transport
        self.localAddr = IpAddr(ini: ini, family: family, foreign: false)
        self.localPort = Self.port(from: ini.insi_lport)
        self.remoteAddr = IpAddr(ini: ini, family: family, foreign: true)
        self.remotePort = Self.port(from: ini.insi_fport)
        self.state = state
    }

    var isOpen: Bool {
        if localPort == 0 { return false }
        switch transport {
        case .tcp: return state == .listen
        case .udp: return !hasPeer
        }
    }

    var hasPeer: Bool {
        remotePort != 0 && !remoteAddr.isUnspecified
    }

    var isActivePeer: Bool {
        if !hasPeer || isOpen { return false }
        switch transport {
        case .tcp: return state?.isActivePeer == true
        case .udp: return true
        }
    }

    var serviceKey: ServiceKey {
        ServiceKey(family: family, transport: transport, port: localPort)
    }

    var localEndpoint: String {
        localAddr.isUnspecified ? "*:\(localPort)" : localAddr.endpoint(port: localPort)
    }

    private static func port(from raw: Int32) -> UInt16 {
        UInt16(bigEndian: UInt16(truncatingIfNeeded: raw))
    }
}

// MARK: - Rows

private struct Row: Comparable {
    static let headers = [
        "PORT", "TYPE", "PROTO", "STATE", "LOCAL", "PID", "PPID", "NAME", "USER", "GROUP", "PATH",
        "CLIENTS",
    ]

    let port: UInt16
    let transport: Transport
    let family: IpVer
    let state: TcpState?
    let local: String
    let pid: Int32
    let ppid: Int32
    let name: String
    let user: String
    let group: String
    let path: String
    let clients: [String]

    var cells: [String] {
        [
            String(port),
            transport.label,
            family.label,
            state?.label ?? "-",
            local,
            String(pid),
            String(ppid),
            name.isEmpty ? "-" : name,
            user,
            group,
            path.isEmpty ? "-" : path,
            clients.isEmpty ? "-" : clients.joined(separator: ", "),
        ]
    }

    static func < (lhs: Row, rhs: Row) -> Bool {
        if lhs.port != rhs.port { return lhs.port < rhs.port }
        if lhs.transport != rhs.transport { return lhs.transport.rawValue < rhs.transport.rawValue }
        if lhs.family != rhs.family { return lhs.family.rawValue < rhs.family.rawValue }
        if lhs.local != rhs.local {
            return lhs.local.utf8.lexicographicallyPrecedes(rhs.local.utf8)
        }
        return lhs.pid < rhs.pid
    }
}

// MARK: - Process inspection

private struct ProcessDetails {
    let name: String
    let path: String

    init(pid: Int32) {
        let path = ProcessInspector.path(for: pid)
        let name = ProcessInspector.name(for: pid)
        self.path = path
        self.name = name.isEmpty ? ProcessInspector.baseName(of: path) : name
    }
}

private enum ProcessInspector {
    static func name(for pid: Int32) -> String {
        readString { buffer in
            proc_name(pid, buffer.baseAddress, UInt32(buffer.count))
        }
    }

    static func path(for pid: Int32) -> String {
        readString { buffer in
            proc_pidpath(pid, buffer.baseAddress, UInt32(buffer.count))
        }
    }

    static func baseName(of path: String) -> String {
        if path.isEmpty { return "" }
        var trimmed = path
        while trimmed.count > 1 && trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        if trimmed == "/" { return "" }
        if let slash = trimmed.lastIndex(of: "/") {
            return String(trimmed[trimmed.index(after: slash)...])
        }
        return trimmed
    }

    private static func readString(
        _ read: (inout UnsafeMutableBufferPointer<CChar>) -> Int32
    ) -> String {
        var buffer = [CChar](repeating: 0, count: pidPathInfoMaxSize)
        let returned = buffer.withUnsafeMutableBufferPointer(read)
        guard returned > 0 else { return "" }
        return String(cString: buffer)
    }
}

// MARK: - Accounts

private enum AccountName {
    static func user(uid: UInt32) -> String {
        let name = user_from_uid(uid, returnNilForUnknownAccount).map { String(cString: $0) }
        return format(uid, name: name)
    }

    static func group(gid: UInt32) -> String {
        let name = group_from_gid(gid, returnNilForUnknownAccount).map { String(cString: $0) }
        return format(gid, name: name)
    }

    private static func format(_ id: UInt32, name: String?) -> String {
        guard let name, !name.isEmpty else { return "\(id)" }
        return "\(id) (\(name))"
    }
}

// MARK: - Socket collection

private enum SocketCollector {
    static func collect() throws -> [Socket] {
        var sockets: [Socket] = []
        for pid in try listPids() {
            sockets.append(contentsOf: processSockets(for: pid))
        }
        return sockets
    }

    private static func listPids() throws -> [Int32] {
        let needed = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
        if needed <= 0 {
            throw LopError("could not list processes: errno \(errno)")
        }

        let count = Int(needed) / MemoryLayout<UInt32>.size
        var pids = [UInt32](repeating: 0, count: count)
        let returned = pids.withUnsafeMutableBytes { buffer in
            proc_listpids(UInt32(PROC_ALL_PIDS), 0, buffer.baseAddress, Int32(buffer.count))
        }
        if returned <= 0 {
            throw LopError("could not list processes: errno \(errno)")
        }

        let items = Int(returned) / MemoryLayout<UInt32>.size
        return pids.prefix(items).map { Int32(bitPattern: $0) }
    }

    private static func processSockets(for pid: Int32) -> [Socket] {
        var bsd = proc_bsdinfo()
        guard pidInfo(pid, Int32(PROC_PIDTBSDINFO), 0, &bsd) > 0 else {
            return []
        }

        let nfiles = Int(bsd.pbi_nfiles)
        if nfiles == 0 { return [] }

        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: nfiles)
        let returned = fds.withUnsafeMutableBytes { buffer in
            proc_pidinfo(pid, Int32(PROC_PIDLISTFDS), 0, buffer.baseAddress, Int32(buffer.count))
        }
        guard returned > 0 else { return [] }

        let fdCount = Int(returned) / MemoryLayout<proc_fdinfo>.size
        var sockets: [Socket] = []
        for fd in fds.prefix(fdCount) where fd.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
            var si = socket_fdinfo()
            guard pidFdInfo(pid, fd.proc_fd, Int32(PROC_PIDFDSOCKETINFO), &si) > 0 else {
                continue
            }

            if let socket = Socket(
                fdinfo: si,
                pid: pid,
                ppid: Int32(bitPattern: bsd.pbi_ppid),
                uid: bsd.pbi_uid,
                gid: bsd.pbi_gid
            ) {
                sockets.append(socket)
            }
        }
        return sockets
    }

    private static func pidInfo<T>(_ pid: Int32, _ flavor: Int32, _ arg: UInt64, _ value: inout T)
        -> Int32
    {
        withUnsafeMutablePointer(to: &value) { ptr in
            proc_pidinfo(pid, flavor, arg, ptr, Int32(MemoryLayout<T>.size))
        }
    }

    private static func pidFdInfo<T>(_ pid: Int32, _ fd: Int32, _ flavor: Int32, _ value: inout T)
        -> Int32
    {
        withUnsafeMutablePointer(to: &value) { ptr in
            proc_pidfdinfo(pid, fd, flavor, ptr, Int32(MemoryLayout<T>.size))
        }
    }
}

// MARK: - Row building

private struct PeerIndex {
    private struct Peer {
        let localAddress: IpAddr
        let endpoint: String
    }

    private var peersByService: [ServiceKey: [Peer]] = [:]

    init(sockets: [Socket]) {
        for socket in sockets where socket.isActivePeer {
            peersByService[socket.serviceKey, default: []].append(
                Peer(
                    localAddress: socket.localAddr,
                    endpoint: socket.remoteAddr.endpoint(port: socket.remotePort)
                )
            )
        }
    }

    func endpoints(for socket: Socket) -> [String] {
        let peers = peersByService[socket.serviceKey] ?? []
        let visible = peers.filter {
            socket.localAddr.isUnspecified || $0.localAddress == socket.localAddr
        }
        return Set(visible.map(\.endpoint)).sorted {
            $0.utf8.lexicographicallyPrecedes($1.utf8)
        }
    }
}

private enum RowBuilder {
    static func build(from sockets: [Socket], peers: PeerIndex) -> [Row] {
        var rows: [Row] = []
        var seen = Set<SeenKey>()
        var processes: [Int32: ProcessDetails] = [:]

        for socket in sockets where socket.isOpen {
            let seenKey = SeenKey(
                service: socket.serviceKey,
                pid: socket.pid,
                localAddress: socket.localAddr
            )
            guard seen.insert(seenKey).inserted else { continue }

            let process = processDetails(for: socket.pid, cache: &processes)
            rows.append(
                Row(
                    port: socket.localPort,
                    transport: socket.transport,
                    family: socket.family,
                    state: socket.state,
                    local: socket.localEndpoint,
                    pid: socket.pid,
                    ppid: socket.ppid,
                    name: process.name,
                    user: AccountName.user(uid: socket.uid),
                    group: AccountName.group(gid: socket.gid),
                    path: process.path,
                    clients: peers.endpoints(for: socket)
                )
            )
        }

        return rows
    }

    private static func processDetails(
        for pid: Int32,
        cache: inout [Int32: ProcessDetails]
    ) -> ProcessDetails {
        if let cached = cache[pid] { return cached }
        let details = ProcessDetails(pid: pid)
        cache[pid] = details
        return details
    }
}

// MARK: - Output

private struct Table {
    let headers: [String]
    let rows: [[String]]

    func render() -> String {
        let widths = columnWidths()
        var lines = [
            formatted(headers, widths: widths),
            formatted(widths.map { String(repeating: "-", count: $0) }, widths: widths),
        ]
        lines.append(contentsOf: rows.map { formatted($0, widths: widths) })
        return lines.joined(separator: "\n")
    }

    private func columnWidths() -> [Int] {
        var widths = headers.map { $0.unicodeScalars.count }
        for row in rows {
            for (index, cell) in row.enumerated() {
                widths[index] = max(widths[index], cell.unicodeScalars.count)
            }
        }
        return widths
    }

    private func formatted(_ cells: [String], widths: [Int]) -> String {
        var line = ""
        for (index, cell) in cells.enumerated() {
            if index == cells.count - 1 {
                line += cell
            } else {
                line += pad(cell, to: widths[index]) + "  "
            }
        }
        return line
    }

    private func pad(_ text: String, to width: Int) -> String {
        let missing = width - text.unicodeScalars.count
        return missing > 0 ? text + String(repeating: " ", count: missing) : text
    }
}

// MARK: - Help

private func printHelp() {
    print(
        """
        lop \(currentVersion()) - list open TCP/UDP ports on macOS

        Usage: lop [OPTIONS]

        Options:
          -h, --help       Show this help
          -V, --version    Show the version

        Columns:
          PORT     Local port number (ascending)
          TYPE     Transport protocol (TCP or UDP)
          PROTO    IP version (IPv4 or IPv6)
          STATE    TCP socket state (LISTEN, ESTABLISHED, ...), '-' for UDP
          LOCAL    Local bind address and port ('*' means all interfaces)
          PID      Process ID holding the port
          PPID     Parent process ID
          NAME     Process name
          USER     Effective user ID and name, e.g. 501 (nat)
          GROUP    Effective group ID and name, e.g. 20 (staff)
          PATH     Full path to the process executable
          CLIENTS  Remote address:port of connected peers ('-' if none)

        Run with sudo to see ports held by other users and system daemons.

        TCP ports are shown when listening. UDP ports are shown when bound and
        unconnected; connected UDP sockets are reported as peers. macOS only.
        """
    )
}

// MARK: - CLI

private struct LopError: Error {
    let message: String
    let showsUsageHint: Bool

    init(_ message: String, showsUsageHint: Bool = false) {
        self.message = message
        self.showsUsageHint = showsUsageHint
    }

    var exitCode: Int32 {
        showsUsageHint ? usageErrorExitCode : failureExitCode
    }

    static func usage(_ message: String) -> LopError {
        LopError(message, showsUsageHint: true)
    }
}

private enum Command {
    case run
    case help
    case version

    init(arguments: [String]) throws {
        switch arguments.first {
        case nil:
            self = .run
        case "-h", "--help":
            self = .help
        case "-V", "--version":
            self = .version
        case let other?:
            throw LopError.usage("unknown argument: \(other)")
        }
    }
}

private func warnIfNotRoot() {
    if geteuid() != rootUserId && isatty(STDERR_FILENO) != 0 {
        fputs(
            "lop: warning: not running as root; processes owned by other users may be hidden\n",
            stderr
        )
    }
}

private func writeStderr(_ text: String) {
    fputs(text, stderr)
}

private func run() throws {
    warnIfNotRoot()

    let sockets = try SocketCollector.collect()
    let peers = PeerIndex(sockets: sockets)
    let rows = RowBuilder.build(from: sockets, peers: peers).sorted()
    print(Table(headers: Row.headers, rows: rows.map { $0.cells }).render())
}

private func runMain(arguments: [String]) -> Int32 {
    do {
        switch try Command(arguments: arguments) {
        case .help:
            printHelp()
        case .version:
            print("lop \(currentVersion())")
        case .run:
            try run()
        }
        return successExitCode
    } catch let error as LopError {
        writeStderr("lop: \(error.message)\n")
        if error.showsUsageHint {
            writeStderr("Try 'lop --help'.\n")
        }
        return error.exitCode
    } catch {
        writeStderr("lop: \(error)\n")
        return failureExitCode
    }
}

exit(runMain(arguments: Array(CommandLine.arguments.dropFirst())))
