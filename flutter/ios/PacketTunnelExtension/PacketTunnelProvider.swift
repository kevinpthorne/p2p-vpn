import Darwin
import Foundation
import NetworkExtension
import P2pvpn

// Only this process owns the runtime engine. Runner owns the management HTTP
// listener and saved profiles; the provider opens only its pinned snapshot.
final class PacketTunnelProvider: NEPacketTunnelProvider, MobilePlatformTunCallbackProtocol {
    private enum Phase { case idle, starting, running, stopping }

    private let lifecycleQueue = DispatchQueue(label: "com.p2pvpn.provider.lifecycle")
    private let stopQueue = DispatchQueue(label: "com.p2pvpn.provider.stop")
    private let inboundQueue = DispatchQueue(label: "com.p2pvpn.provider.inbound")
    private let outboundQueue = DispatchQueue(label: "com.p2pvpn.provider.outbound")
    private let messageQueue = DispatchQueue(label: "com.p2pvpn.provider.messages")
    private let settingsQueue = DispatchQueue(label: "com.p2pvpn.provider.settings")
    private let settingsQueueKey = DispatchSpecificKey<Bool>()
    private let lock = NSLock()
    private let pumps = DispatchGroup()

    // lock protects lifecycle state; settingsQueue alone owns settings state.
    private var phase: Phase = .idle
    private var generation: UInt64 = 0
    private var engine: MobileEngine?
    private var startReply: Once<Error?>?
    private var settings = TunnelSettings()
    private var settingsJob: SettingsJob?
    private var settingsJobs: [SettingsJob] = []

    override init() {
        super.init()
        settingsQueue.setSpecific(key: settingsQueueKey, value: true)
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let reply = Once(completionHandler)
        lock.lock()
        guard phase == .idle else {
            lock.unlock()
            reply.call(Self.failure("A provider session is already active."))
            return
        }
        generation &+= 1
        let token = generation
        phase = .starting
        startReply = reply
        lock.unlock()

        lifecycleQueue.async { [self] in
            var created: MobileEngine?
            do {
                settingsQueue.sync { settings = TunnelSettings() }
                let descriptor = try snapshotDescriptor()
                guard let container = FileManager.default.containerURL(
                    forSecurityApplicationGroupIdentifier: "group.com.p2pvpn.app"
                ) else {
                    throw Self.failure("The shared App Group container is unavailable. Check provisioning and entitlements.")
                }
                let root = container.appendingPathComponent("p2p-vpn", isDirectory: true)
                guard isActive(token) else { throw Self.cancelled() }
                var creationError: NSError?
                guard let runtime = MobileNewEngine(root.path, self, &creationError) else {
                    throw creationError ?? Self.failure("Could not create the packet-tunnel engine.")
                }
                created = runtime
                lock.lock()
                let accepted = generation == token && phase == .starting
                if accepted { engine = runtime }
                lock.unlock()
                guard accepted else { throw Self.cancelled() }

                // Go verifies containment, snapshot format, and exact-byte SHA256
                // before creating a unique private runtime data directory.
                try runtime.startIOSPacketTunnelSnapshot(descriptor.path, revision: descriptor.revision)
                lock.lock()
                let started = generation == token && phase == .starting
                if started { phase = .running; startReply = nil }
                lock.unlock()
                guard started else { throw Self.cancelled() }
                startPumps(runtime, token: token)
                reply.call(nil)
            } catch {
                if let runtime = created {
                    do { try runtime.stopAPIServer() }
                    catch { NSLog("P2P VPN startup cleanup: %@", String(describing: error)) }
                }
                lock.lock()
                if generation == token && phase != .stopping {
                    phase = .idle
                    engine = nil
                    startReply = nil
                }
                lock.unlock()
                reply.call(error)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        // Revoke admission and unblock settings callbacks before waiting for Go.
        lock.lock()
        phase = .stopping
        let runtime = engine
        let pendingStart = startReply
        startReply = nil
        lock.unlock()
        pendingStart?.call(Self.cancelled())
        settingsQueue.async { [self] in
            settingsJob?.complete.call(Self.cancelled())
            settingsJob = nil
            let queued = settingsJobs
            settingsJobs.removeAll()
            queued.forEach { $0.complete.call(Self.cancelled()) }
        }

        // Startup owns lifecycleQueue. Full engine disposal cancels its context
        // immediately and also rejects a start racing before Go entry.
        stopQueue.async { [self] in
            if let runtime = runtime {
                do { try runtime.stopAPIServer() }
                catch { NSLog("P2P VPN stop: %@", String(describing: error)) }
            }
            lifecycleQueue.async { [self] in
                pumps.notify(queue: lifecycleQueue) { [self] in
                    // NE may discard a pending readPackets callback at stop.
                    inboundQueue.async { [self] in
                        settingsQueue.async { [self] in
                            settings = TunnelSettings()
                            lock.lock()
                            engine = nil
                            phase = .idle
                            lock.unlock()
                            completionHandler()
                        }
                    }
                }
            }
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let completionHandler = completionHandler else { return }
        let reply = Once(completionHandler)
        guard let message = String(data: messageData, encoding: .utf8) else {
            reply.call(nil)
            return
        }
        lock.lock()
        let runtime = phase == .running ? engine : nil
        lock.unlock()
        guard let runtime = runtime else { reply.call(nil); return }
        messageQueue.async {
            // Preserve the real correlated response. The Go dispatcher owns
            // version, operation, profile, and stale-session validation.
            // This generated nonnull-string method retains NSErrorPointer;
            // packet/BOOL methods instead import as throwing Swift methods.
            var runtimeError: NSError?
            let response = runtime.handleRuntimeMessage(message, error: &runtimeError)
            if let error = runtimeError {
                NSLog("P2P VPN provider message failed: %@", String(describing: error))
                reply.call(nil)
            } else {
                reply.call(response.data(using: .utf8))
            }
        }
    }

    // These synchronous Go callbacks may wait on a Go/lifecycle worker only.
    // settingsQueue submits asynchronous NE operations, never waits on itself,
    // and executes the next mutation only after the OS completion has arrived.
    func onConfigure(_ ipCIDR: String?) throws {
        guard let ipCIDR = ipCIDR else { throw Self.failure("Missing IPv4 configuration.") }
        let address = try IPv4CIDR(ipCIDR)
        try updateSettings { old in
            var next = old
            next.address = address
            return next
        }
    }

    func onAddRoute(_ subnetCIDR: String?) throws {
        guard let subnetCIDR = subnetCIDR else { throw Self.failure("Missing IPv4 route.") }
        let route = try IPv4CIDR(subnetCIDR)
        try updateSettings { old in
            var next = old
            next.routes[route.canonical] = route
            return next
        }
    }

    func onDeleteRoute(_ subnetCIDR: String?) throws {
        guard let subnetCIDR = subnetCIDR else { throw Self.failure("Missing IPv4 route.") }
        let route = try IPv4CIDR(subnetCIDR)
        // NE retires the entire interface at stop; never submit fresh settings
        // from Go's route cleanup after the provider has revoked admission.
        lock.lock()
        let stopping = phase == .stopping
        lock.unlock()
        if stopping { return }
        try updateSettings { old in
            var next = old
            next.routes.removeValue(forKey: route.canonical)
            return next
        }
    }

    func protectSocket(_ fd: Int) -> Bool {
        // NEPacketTunnelProvider's own sockets use the provider's underlying
        // network, outside packetFlow capture. Do not use desktop interface
        // binding, process-wide exemptions, or Android socket APIs on iOS.
        return true
    }

    func onStatusChanged(_ connected: Bool, profileName: String?, virtualIP: String?) {
        // This is reported runtime truth, not an alternate native lifecycle.
        NSLog("P2P VPN runtime connected=%@ profile=%@ ip=%@",
              connected ? "true" : "false", profileName ?? "", virtualIP ?? "")
    }

    private func startPumps(_ runtime: MobileEngine, token: UInt64) {
        pumps.enter()
        outboundQueue.async { [self] in
            defer { pumps.leave() }
            do {
                while isRunning(token) {
                    // NSError** consumes the nullable NSData error sentinel:
                    // the successful Swift return is nonoptional Data.
                    let packet = try runtime.readOutboundPacket()
                    guard isRunning(token) else { return }
                    guard Self.isIPv4(packet) else { continue }
                    if !packetFlow.writePackets([packet], withProtocols: [NSNumber(value: AF_INET)]) {
                        throw Self.failure("Network Extension rejected an outbound IPv4 packet.")
                    }
                }
            } catch {
                failRunningSession(error, token: token)
            }
        }
        readNextPacketBatch(runtime, token: token)
    }

    private func readNextPacketBatch(_ runtime: MobileEngine, token: UInt64) {
        guard isRunning(token) else { return }
        packetFlow.readPackets { [weak self, weak runtime] packets, protocols in
            guard let self = self, let runtime = runtime, self.isRunning(token) else { return }
            self.inboundQueue.async {
                guard self.isRunning(token) else { return }
                do {
                    for (index, packet) in packets.enumerated() {
                        guard self.isRunning(token) else { return }
                        guard index < protocols.count,
                              protocols[index].int32Value == AF_INET,
                              Self.isIPv4(packet) else { continue }
                        try runtime.writeInboundPacket(packet)
                    }
                    // Exactly one outstanding read; never recurse on the NE
                    // completion queue or block it inside a Go packet write.
                    self.readNextPacketBatch(runtime, token: token)
                } catch {
                    self.failRunningSession(error, token: token)
                }
            }
        }
    }

    private func failRunningSession(_ error: Error, token: UInt64) {
        lock.lock()
        let active = generation == token && phase == .running
        if active { phase = .stopping }
        lock.unlock()
        guard active else { return }
        // Cancellation asks the OS to stop the provider. Proactively release
        // packet queues too; do not depend on an outbound blocked reader ending.
        lifecycleQueue.async { [self] in
            lock.lock()
            let runtime = engine
            lock.unlock()
            do { try runtime?.stopTunnel() }
            catch { NSLog("P2P VPN failed-session cleanup: %@", String(describing: error)) }
            cancelTunnelWithError(error)
        }
    }

    private func isActive(_ token: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return generation == token && (phase == .starting || phase == .running)
    }

    private func isRunning(_ token: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return generation == token && phase == .running
    }

    private func updateSettings(_ mutate: @escaping (TunnelSettings) throws -> TunnelSettings) throws {
        guard !Thread.isMainThread, DispatchQueue.getSpecific(key: settingsQueueKey) != true else {
            throw Self.failure("Network settings callbacks require a dedicated worker thread.")
        }
        lock.lock()
        let token = generation
        let active = phase == .starting || phase == .running
        lock.unlock()
        guard active else { throw Self.cancelled() }
        let done = DispatchSemaphore(value: 0)
        let result = SettingsResult()
        settingsQueue.async { [self] in
            settingsJobs.append(SettingsJob(token: token, mutate: mutate) { error in
                result.error = error
                done.signal()
            })
            runNextSettingsJob()
        }
        done.wait()
        if let error = result.error { throw error }
    }

    private func runNextSettingsJob() {
        guard settingsJob == nil, !settingsJobs.isEmpty else { return }
        let job = settingsJobs.removeFirst()
        settingsJob = job
        do {
            lock.lock()
            let active = generation == job.token &&
                (phase == .starting || phase == .running)
            lock.unlock()
            guard active else { throw Self.cancelled() }
            let next = try job.mutate(settings)
            if next == settings {
                finishSettingsJob(job, error: nil)
                return
            }
            let networkSettings = try next.networkSettings()
            setTunnelNetworkSettings(networkSettings) { [self] error in
                settingsQueue.async { [self] in
                    guard settingsJob === job else { return }
                    lock.lock()
                    let active = generation == job.token && (phase == .starting || phase == .running)
                    lock.unlock()
                    if error == nil && active { settings = next }
                    finishSettingsJob(job, error: active ? error : Self.cancelled())
                }
            }
        } catch {
            finishSettingsJob(job, error: error)
        }
    }

    private func finishSettingsJob(_ job: SettingsJob, error: Error?) {
        guard settingsJob === job else { return }
        job.complete.call(error)
        settingsJob = nil
        // Avoid stack growth when many queued operations are already idempotent.
        settingsQueue.async { [self] in runNextSettingsJob() }
    }

    private func snapshotDescriptor() throws -> (path: String, revision: String) {
        guard let tunnelProtocol = protocolConfiguration as? NETunnelProviderProtocol,
              let descriptor = tunnelProtocol.providerConfiguration,
              let profileID = descriptor["profile_id"] as? String, !profileID.isEmpty,
              let path = descriptor["snapshot_path"] as? String, !path.isEmpty,
              let revision = descriptor["revision"] as? String,
              revision.utf8.count == 64,
              revision.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw Self.failure("The saved VPN configuration has no valid pinned snapshot descriptor.")
        }
        // Go is the final authority on containment/revision. Never consult a
        // mutable profile or a Runner HTTP endpoint when this descriptor fails.
        return (path, revision)
    }

    private static func isIPv4(_ packet: Data) -> Bool {
        return packet.count >= 20 && packet.first.map { $0 >> 4 == 4 } == true
    }

    private static func failure(_ message: String) -> NSError {
        return NSError(domain: "com.p2pvpn.PacketTunnelExtension", code: 1,
                       userInfo: [NSLocalizedDescriptionKey: message])
    }

    private static func cancelled() -> NSError {
        return NSError(domain: NSCocoaErrorDomain, code: NSUserCancelledError,
                       userInfo: [NSLocalizedDescriptionKey: "The VPN session was stopped."])
    }
}

private struct TunnelSettings: Equatable {
    var address: IPv4CIDR?
    var routes: [String: IPv4CIDR] = [:]

    func networkSettings() throws -> NEPacketTunnelNetworkSettings {
        guard let address = address else {
            throw NSError(domain: "com.p2pvpn.PacketTunnelExtension", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "IPv4 address must be configured before routes."])
        }
        let result = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: [address.address], subnetMasks: [address.mask])
        var included = routes
        // The mesh remains reachable even when the client accepts no advertised
        // subnet. Deduplicate a peer route identical to the mesh prefix.
        included[address.canonical] = address
        ipv4.includedRoutes = included.keys.sorted().compactMap { included[$0]?.route }
        result.ipv4Settings = ipv4
        result.mtu = NSNumber(value: 1420)
        // IPv6 and DNS settings are deliberately not fabricated by this IPv4 VPN.
        return result
    }
}

private struct IPv4CIDR: Equatable {
    let address: String
    let mask: String
    let canonical: String
    private let network: String

    init(_ value: String) throws {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = Int(parts[1]), (0...32).contains(prefix) else {
            throw Self.invalid(value)
        }
        var parsed = in_addr()
        let text = String(parts[0])
        guard text.withCString({ inet_pton(AF_INET, $0, &parsed) }) == 1 else {
            throw Self.invalid(value)
        }
        let bits = UInt32(bigEndian: parsed.s_addr)
        let maskBits: UInt32 = prefix == 0 ? 0 : UInt32.max << (32 - prefix)
        address = Self.dotted(bits)
        mask = Self.dotted(maskBits)
        network = Self.dotted(bits & maskBits)
        canonical = "\(network)/\(prefix)"
    }

    var route: NEIPv4Route {
        return NEIPv4Route(destinationAddress: network, subnetMask: mask)
    }

    private static func dotted(_ bits: UInt32) -> String {
        return "\(bits >> 24).\((bits >> 16) & 255).\((bits >> 8) & 255).\(bits & 255)"
    }

    private static func invalid(_ value: String) -> NSError {
        return NSError(domain: "com.p2pvpn.PacketTunnelExtension", code: 3,
                       userInfo: [NSLocalizedDescriptionKey: "Invalid IPv4 CIDR: \(value)"])
    }
}

private final class SettingsJob {
    let token: UInt64
    let mutate: (TunnelSettings) throws -> TunnelSettings
    let complete: Once<Error?>

    init(token: UInt64, mutate: @escaping (TunnelSettings) throws -> TunnelSettings,
         complete: @escaping (Error?) -> Void) {
        self.token = token
        self.mutate = mutate
        self.complete = Once(complete)
    }
}

// Semaphore handoff synchronizes this value between the settings and Go workers.
private final class SettingsResult {
    var error: Error?
}

private final class Once<Value> {
    private let lock = NSLock()
    private var callback: ((Value) -> Void)?

    init(_ callback: @escaping (Value) -> Void) { self.callback = callback }

    func call(_ value: Value) {
        lock.lock()
        let action = callback
        callback = nil
        lock.unlock()
        action?(value)
    }
}
