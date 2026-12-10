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

private let activeTcpStates: Set<Int32> = [
    TSI_S_SYN_RECEIVED_VALUE,
    TSI_S_ESTABLISHED_VALUE,
    TSI_S_CLOSE_WAIT_VALUE,
    TSI_S_FIN_WAIT_1_VALUE,
    TSI_S_CLOSING_VALUE,
    TSI_S_LAST_ACK_VALUE,
    TSI_S_FIN_WAIT_2_VALUE,
]

// MARK: - Basic types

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

// MARK: - Socket model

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
    let state: Int32?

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
        var state: Int32? = nil

        if transport == .tcp && (kind == Int32(SOCKINFO_TCP) || kind == Int32(SOCKINFO_IN)) {
            let tcp = si.psi.soi_proto.pri_tcp
            ini = tcp.tcpsi_ini
            state = tcp.tcpsi_state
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
        self.localAddr = readAddr(ini, family: family, foreign: false)
        self.localPort = readPort(ini.insi_lport)
        self.remoteAddr = readAddr(ini, family: family, foreign: true)
        self.remotePort = readPort(ini.insi_fport)
        self.state = state
    }

    var isOpen: Bool {
        if localPort == 0 { return false }
        switch transport {
        case .tcp: return state == TSI_S_LISTEN_VALUE
        case .udp: return !hasPeer
        }
    }

    var hasPeer: Bool {
        remotePort != 0 && !remoteAddr.isUnspecified
    }

    var isActivePeer: Bool {
        if !hasPeer || isOpen { return false }
        switch transport {
        case .tcp:
            guard let state else { return false }
            return activeTcpStates.contains(state)
        case .udp:
            return true
        }
    }
}

private struct Row {
    let port: UInt16
    let transport: Transport
    let family: IpVer
    let state: Int32?
    let local: String
    let pid: Int32
    let ppid: Int32
    var name: String
    let user: String
    let group: String
    var path: String
    let clients: [String]
}

private struct ClientKey: Hashable {
    let family: IpVer
    let transport: Transport
    let port: UInt16
}

private struct SeenKey: Hashable {
    let family: IpVer
    let transport: Transport
    let port: UInt16
    let pid: Int32
    let localAddr: IpAddr
}

private typealias Clients = [ClientKey: [(IpAddr, String)]]

// MARK: - libproc helpers

private func readPort(_ raw: Int32) -> UInt16 {
    return UInt16(bigEndian: UInt16(truncatingIfNeeded: raw))
}

private func readAddr(_ ini: in_sockinfo, family: IpVer, foreign: Bool) -> IpAddr {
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
        let sAddr: UInt32 = foreign
            ? ini.insi_faddr.ina_46.i46a_addr4.s_addr
            : ini.insi_laddr.ina_46.i46a_addr4.s_addr
        let bytes = withUnsafeBytes(of: sAddr) { Array($0) }
        return IpAddr(version: .v4, bytes: bytes)
    case .v6:
        let addr6 = foreign ? ini.insi_faddr.ina_6 : ini.insi_laddr.ina_6
        let bytes = withUnsafeBytes(of: addr6) { Array($0) }
        return IpAddr(version: .v6, bytes: bytes)
    }
}

private func pidInfo<T>(_ pid: Int32, _ flavor: Int32, _ arg: UInt64, _ value: inout T) -> Int32 {
    return withUnsafeMutablePointer(to: &value) { ptr in
        proc_pidinfo(pid, flavor, arg, ptr, Int32(MemoryLayout<T>.size))
    }
}

private func pidFdInfo<T>(_ pid: Int32, _ fd: Int32, _ flavor: Int32, _ value: inout T) -> Int32 {
    return withUnsafeMutablePointer(to: &value) { ptr in
        proc_pidfdinfo(pid, fd, flavor, ptr, Int32(MemoryLayout<T>.size))
    }
}

// MARK: - Collection

private func listPids() throws -> [Int32] {
    let needed = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
    if needed <= 0 {
        throw CliError("could not list processes: errno \(errno)")
    }

    let count = Int(needed) / MemoryLayout<UInt32>.size
    var pids = [UInt32](repeating: 0, count: count)
    let returned = pids.withUnsafeMutableBytes { buffer in
        proc_listpids(UInt32(PROC_ALL_PIDS), 0, buffer.baseAddress, Int32(buffer.count))
    }
    if returned <= 0 {
        throw CliError("could not list processes: errno \(errno)")
    }

    let items = Int(returned) / MemoryLayout<UInt32>.size
    return pids.prefix(items).map { Int32(bitPattern: $0) }
}

private func collectSockets() throws -> [Socket] {
    var sockets: [Socket] = []
    for pid in try listPids() {
        sockets.append(contentsOf: processSockets(pid))
    }
    return sockets
}

private func processSockets(_ pid: Int32) -> [Socket] {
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
    for i in 0..<fdCount {
        let fd = fds[i]
        if fd.proc_fdtype != UInt32(PROX_FDTYPE_SOCKET) { continue }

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

// MARK: - Row building

private func groupClients(_ sockets: [Socket]) -> Clients {
    var clients: Clients = [:]
    for socket in sockets where socket.isActivePeer {
        let key = ClientKey(family: socket.family, transport: socket.transport, port: socket.localPort)
        clients[key, default: []].append(
            (socket.localAddr, formatEndpoint(socket.remoteAddr, socket.remotePort))
        )
    }
    return clients
}

private func buildRows(_ sockets: [Socket], _ clients: Clients) -> [Row] {
    var rows: [Row] = []
    var seen = Set<SeenKey>()

    for socket in sockets where socket.isOpen {
        let key = SeenKey(
            family: socket.family,
            transport: socket.transport,
            port: socket.localPort,
            pid: socket.pid,
            localAddr: socket.localAddr
        )
        if seen.contains(key) { continue }
        seen.insert(key)

        rows.append(
            Row(
                port: socket.localPort,
                transport: socket.transport,
                family: socket.family,
                state: socket.state,
                local: localEndpoint(socket),
                pid: socket.pid,
                ppid: socket.ppid,
                name: "",
                user: formatIdName(socket.uid, userFromUid(socket.uid)),
                group: formatIdName(socket.gid, groupFromGid(socket.gid)),
                path: "",
                clients: clientsFor(socket, clients)
            )
        )
    }

    return rows
}

private func localEndpoint(_ socket: Socket) -> String {
    if socket.localAddr.isUnspecified {
        return "*:\(socket.localPort)"
    }
    return formatEndpoint(socket.localAddr, socket.localPort)
}

private func clientsFor(_ socket: Socket, _ clients: Clients) -> [String] {
    var endpoints = Set<String>()
    if let list = clients[ClientKey(family: socket.family, transport: socket.transport, port: socket.localPort)] {
        for (clientLocal, endpoint) in list {
            if socket.localAddr.isUnspecified || clientLocal == socket.localAddr {
                endpoints.insert(endpoint)
            }
        }
    }
    return endpoints.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) }
}

// MARK: - Process info

private func resolveProcessInfo(_ rows: inout [Row]) {
    var details: [Int32: (String, String)] = [:]
    for row in rows where details[row.pid] == nil {
        details[row.pid] = processDetails(row.pid)
    }

    for i in rows.indices {
        if let (name, path) = details[rows[i].pid] {
            rows[i].name = name
            rows[i].path = path
        }
    }
}

private func processDetails(_ pid: Int32) -> (String, String) {
    var name = processName(pid)
    let path = processPath(pid)

    if name.isEmpty {
        name = baseName(path)
    }

    return (name, path)
}

private func processName(_ pid: Int32) -> String {
    var buffer = [CChar](repeating: 0, count: pidPathInfoMaxSize)
    let returned = buffer.withUnsafeMutableBufferPointer { ptr in
        proc_name(pid, ptr.baseAddress, UInt32(ptr.count))
    }
    guard returned > 0 else { return "" }
    return String(cString: buffer)
}

private func processPath(_ pid: Int32) -> String {
    var buffer = [CChar](repeating: 0, count: pidPathInfoMaxSize)
    let returned = buffer.withUnsafeMutableBufferPointer { ptr in
        proc_pidpath(pid, ptr.baseAddress, UInt32(ptr.count))
    }
    guard returned > 0 else { return "" }
    return String(cString: buffer)
}

private func baseName(_ path: String) -> String {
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

// MARK: - Account names

private func userFromUid(_ uid: UInt32) -> String? {
    guard let ptr = user_from_uid(uid, returnNilForUnknownAccount) else { return nil }
    return String(cString: ptr)
}

private func groupFromGid(_ gid: UInt32) -> String? {
    guard let ptr = group_from_gid(gid, returnNilForUnknownAccount) else { return nil }
    return String(cString: ptr)
}

private func formatIdName(_ id: UInt32, _ name: String?) -> String {
    if let name, !name.isEmpty {
        return "\(id) (\(name))"
    }
    return "\(id)"
}

// MARK: - Formatting

private func stateLabel(_ state: Int32?) -> String {
    guard let state else { return "-" }
    switch state {
    case TSI_S_CLOSED_VALUE: return "CLOSED"
    case TSI_S_LISTEN_VALUE: return "LISTEN"
    case TSI_S_SYN_SENT_VALUE: return "SYN_SENT"
    case TSI_S_SYN_RECEIVED_VALUE: return "SYN_RCVD"
    case TSI_S_ESTABLISHED_VALUE: return "ESTABLISHED"
    case TSI_S_CLOSE_WAIT_VALUE: return "CLOSE_WAIT"
    case TSI_S_FIN_WAIT_1_VALUE: return "FIN_WAIT_1"
    case TSI_S_CLOSING_VALUE: return "CLOSING"
    case TSI_S_LAST_ACK_VALUE: return "LAST_ACK"
    case TSI_S_FIN_WAIT_2_VALUE: return "FIN_WAIT_2"
    case TSI_S_TIME_WAIT_VALUE: return "TIME_WAIT"
    case TSI_S_RESERVED_VALUE: return "RESERVED"
    default: return "UNKNOWN"
    }
}

private func formatEndpoint(_ addr: IpAddr, _ port: UInt16) -> String {
    switch addr.version {
    case .v4:
        return "\(ipv4String(addr.bytes)):\(port)"
    case .v6:
        if let mapped = addr.mappedIPv4 {
            return "\(ipv4String(mapped)):\(port)"
        }
        return "[\(ipv6String(addr.bytes))]:\(port)"
    }
}

private func ipv4String(_ bytes: [UInt8]) -> String {
    guard bytes.count == ipv4ByteCount else { return "0.0.0.0" }
    return "\(bytes[0]).\(bytes[1]).\(bytes[2]).\(bytes[3])"
}

private func ipv6String(_ bytes: [UInt8]) -> String {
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

// MARK: - Sorting

private func sortRows(_ rows: inout [Row]) {
    rows.sort { a, b in
        if a.port != b.port { return a.port < b.port }
        if a.transport.rawValue != b.transport.rawValue {
            return a.transport.rawValue < b.transport.rawValue
        }
        if a.family.rawValue != b.family.rawValue {
            return a.family.rawValue < b.family.rawValue
        }
        if a.local != b.local {
            return a.local.utf8.lexicographicallyPrecedes(b.local.utf8)
        }
        return a.pid < b.pid
    }
}

// MARK: - Output

private func printTable(_ rows: [Row]) {
    let headers = [
        "PORT", "TYPE", "PROTO", "STATE", "LOCAL", "PID", "PPID", "NAME", "USER", "GROUP", "PATH",
        "CLIENTS",
    ]

    let cells: [[String]] = rows.map { row in
        [
            String(row.port),
            row.transport.label,
            row.family.label,
            stateLabel(row.state),
            row.local,
            String(row.pid),
            String(row.ppid),
            row.name.isEmpty ? "-" : row.name,
            row.user,
            row.group,
            row.path.isEmpty ? "-" : row.path,
            row.clients.isEmpty ? "-" : row.clients.joined(separator: ", "),
        ]
    }

    var widths = headers.map { $0.unicodeScalars.count }
    for row in cells {
        for (i, cell) in row.enumerated() {
            widths[i] = max(widths[i], cell.unicodeScalars.count)
        }
    }

    func pad(_ text: String, _ width: Int) -> String {
        let missing = width - text.unicodeScalars.count
        return missing > 0 ? text + String(repeating: " ", count: missing) : text
    }

    func printRow(_ row: [String]) {
        var line = ""
        for (i, cell) in row.enumerated() {
            if i == row.count - 1 {
                line += cell
            } else {
                line += pad(cell, widths[i]) + "  "
            }
        }
        print(line)
    }

    printRow(headers)
    printRow(widths.map { String(repeating: "-", count: $0) })
    for row in cells {
        printRow(row)
    }
}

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

private struct CliError: Error {
    let message: String
    init(_ message: String) { self.message = message }
}

private enum Command {
    case run
    case help
    case version
}

private func parseArgs() throws -> Command {
    switch CommandLine.arguments.dropFirst().first {
    case nil:
        return .run
    case "-h", "--help":
        return .help
    case "-V", "--version":
        return .version
    case let other?:
        throw CliError("unknown argument: \(other)")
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

private func run() throws {
    warnIfNotRoot()

    let sockets = try collectSockets()
    let clients = groupClients(sockets)
    var rows = buildRows(sockets, clients)

    resolveProcessInfo(&rows)
    sortRows(&rows)
    printTable(rows)
}

private func writeStderr(_ text: String) {
    fputs(text, stderr)
}

do {
    switch try parseArgs() {
    case .help:
        printHelp()
        exit(successExitCode)
    case .version:
        print("lop \(currentVersion())")
        exit(successExitCode)
    case .run:
        break
    }
} catch let error as CliError {
    writeStderr("lop: \(error.message)\n")
    writeStderr("Try 'lop --help'.\n")
    exit(usageErrorExitCode)
}

do {
    try run()
} catch let error as CliError {
    writeStderr("lop: \(error.message)\n")
    exit(failureExitCode)
}
