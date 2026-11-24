import Foundation
import Flutter
import NetworkExtension
import P2pvpn

// Runner is a management process only. The OS-owned extension is the sole node owner.
final class NativeVPNController: NSObject {
  static let shared = NativeVPNController()
  private static let group = "group.com.p2pvpn.app"
  private static let providerID = "com.p2pvpn.app.PacketTunnelExtension"
  private let stateQueue = DispatchQueue(label: "com.p2pvpn.app.vpn-state")
  private let engineQueue = DispatchQueue(label: "com.p2pvpn.app.management")
  private var engine: MobileEngine?
  private var runtimeBridge: RunnerRuntimeBridge?
  private var manager: NETunnelProviderManager?
  private var statusObserver: NSObjectProtocol?
  private var loadingEngine = false
  private var engineWaiters: [(Result<Bool, Error>) -> Void] = []
  private var operationInProgress = false
  private var pending: PendingTransition?

  private struct PendingTransition {
    let id: UUID
    let connecting: Bool
    let completion: (Result<Bool, Error>) -> Void
  }

  static func failure(_ message: String, code: Int = 1) -> NSError {
    NSError(domain: "com.p2pvpn.app.vpn", code: code,
            userInfo: [NSLocalizedDescriptionKey: message])
  }

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    let complete: (Result<Bool, Error>) -> Void = { response in
      DispatchQueue.main.async {
        switch response {
        case .success(let value): result(value)
        case .failure(let error):
          result(FlutterError(code: "native_vpn", message: error.localizedDescription, details: nil))
        }
      }
    }
    switch call.method {
    case "startEngine": startEngine(completion: complete)
    case "prepareVpnPermission": preparePermission(completion: complete)
    case "startNativeVpn":
      guard let arguments = call.arguments as? [String: Any],
            let profileID = arguments["profile_id"] as? String, !profileID.isEmpty else {
        complete(.failure(Self.failure("A profile_id is required.")))
        return
      }
      start(profileID: profileID, completion: complete)
    case "stopNativeVpn": stop(completion: complete)
    default: result(FlutterMethodNotImplemented)
    }
  }

  private func loadManager(completion: @escaping (Result<NETunnelProviderManager, Error>) -> Void) {
    NETunnelProviderManager.loadAllFromPreferences { managers, error in
      self.stateQueue.async {
        if let error = error { completion(.failure(error)); return }
        let existing = managers?.first {
          ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.providerID
        }
        let manager = existing ?? NETunnelProviderManager()
        self.manager = manager
        if let observer = self.statusObserver { NotificationCenter.default.removeObserver(observer) }
        self.statusObserver = NotificationCenter.default.addObserver(
          forName: .NEVPNStatusDidChange, object: manager.connection, queue: nil
        ) { [weak self] _ in
          self?.stateQueue.async { self?.statusChanged() }
        }
        completion(.success(manager))
      }
    }
  }

  func startEngine(completion: @escaping (Result<Bool, Error>) -> Void) {
    stateQueue.async {
      if self.engine != nil { completion(.success(true)); return }
      self.engineWaiters.append(completion)
      guard !self.loadingEngine else { return }
      self.loadingEngine = true
      self.loadManager { response in
        switch response {
        case .failure(let error): self.finishEngineStart(.failure(error))
        case .success:
          self.engineQueue.async {
            do {
              guard let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: Self.group) else {
                throw Self.failure("App Group container is unavailable. Provision both targets for group.com.p2pvpn.app and Network Extension packet-tunnel-provider.")
              }
              let dataRoot = root.appendingPathComponent("p2p-vpn", isDirectory: true)
              try FileManager.default.createDirectory(at: dataRoot, withIntermediateDirectories: true,
                                                     attributes: [.posixPermissions: 0o700])
              try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dataRoot.path)
              let bridge = RunnerRuntimeBridge(controller: self)
              var error: NSError?
              guard let engine = MobileNewIOSManagementEngine(dataRoot.path, bridge, &error) else {
                throw error ?? Self.failure("Unable to create iOS management engine.")
              }
              try engine.startAPIServer(4040)
              self.stateQueue.async {
                self.engine = engine
                self.runtimeBridge = bridge
                self.finishEngineStart(.success(true))
              }
            } catch {
              self.stateQueue.async { self.finishEngineStart(.failure(error)) }
            }
          }
        }
      }
    }
  }

  private func finishEngineStart(_ response: Result<Bool, Error>) {
    loadingEngine = false
    let waiters = engineWaiters
    engineWaiters.removeAll()
    waiters.forEach { $0(response) }
  }

  // saveToPreferences is the OS authorization boundary, not a synthetic permission flag.
  private func save(_ manager: NETunnelProviderManager, descriptor: [String: Any]?,
                    completion: @escaping (Result<Bool, Error>) -> Void) {
    let configuration = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
    configuration.providerBundleIdentifier = Self.providerID
    configuration.serverAddress = "P2P VPN"
    if let descriptor = descriptor { configuration.providerConfiguration = descriptor }
    manager.protocolConfiguration = configuration
    manager.localizedDescription = "P2P VPN"
    manager.isEnabled = true
    manager.saveToPreferences { error in
      self.stateQueue.async {
        if let error = error { completion(.failure(error)); return }
        manager.loadFromPreferences { error in
          self.stateQueue.async {
            if let error = error { completion(.failure(error)); return }
            completion(.success(true))
          }
        }
      }
    }
  }

  private func preparePermission(completion: @escaping (Result<Bool, Error>) -> Void) {
    startEngine { response in
      guard case .success = response else { completion(response); return }
      guard !self.operationInProgress, self.pending == nil, let manager = self.manager else {
        completion(.failure(Self.failure("A VPN lifecycle operation is already in progress."))); return
      }
      self.operationInProgress = true
      self.save(manager, descriptor: nil) { response in
        self.operationInProgress = false
        completion(response)
      }
    }
  }

  private func start(profileID: String, completion: @escaping (Result<Bool, Error>) -> Void) {
    startEngine { response in
      guard case .success = response else { completion(response); return }
      guard !self.operationInProgress, self.pending == nil,
            let manager = self.manager, let engine = self.engine else {
        completion(.failure(Self.failure("A VPN lifecycle operation is already in progress."))); return
      }
      guard manager.connection.status == .disconnected || manager.connection.status == .invalid else {
        completion(.failure(Self.failure("Disconnect the existing VPN before starting a profile."))); return
      }
      self.operationInProgress = true
      self.engineQueue.async {
        do {
          // Nonnull NSString + NSError** remains an explicit error-pointer API
          // in Swift; unlike the generated BOOL methods, it does not throw.
          var profileError: NSError?
          let json = engine.prepareIOSProfile(profileID, error: &profileError)
          if let profileError = profileError { throw profileError }
          guard let bytes = json.data(using: .utf8),
                let descriptor = try JSONSerialization.jsonObject(with: bytes) as? [String: Any],
                descriptor["profile_id"] as? String == profileID,
                let revision = descriptor["revision"] as? String, !revision.isEmpty,
                let path = descriptor["snapshot_path"] as? String, !path.isEmpty else {
            throw Self.failure("The engine returned an invalid pinned profile descriptor.")
          }
          self.stateQueue.async {
            self.save(manager, descriptor: descriptor) { response in
              self.operationInProgress = false
              guard case .success = response else { completion(response); return }
              self.beginTransition(connecting: true, completion: completion)
              do { try manager.connection.startVPNTunnel() }
              catch { self.finishTransition(.failure(error)) }
            }
          }
        } catch {
          self.stateQueue.async {
            self.operationInProgress = false
            completion(.failure(error))
          }
        }
      }
    }
  }

  private func stop(completion: @escaping (Result<Bool, Error>) -> Void) {
    startEngine { response in
      guard case .success = response else { completion(response); return }
      guard !self.operationInProgress, let manager = self.manager else {
        completion(.failure(Self.failure("A VPN configuration operation is already in progress."))); return
      }
      if self.pending != nil { self.finishTransition(.failure(Self.failure("VPN lifecycle operation was cancelled by disconnect."))) }
      switch manager.connection.status {
      case .disconnected, .invalid: completion(.success(true))
      default:
        self.beginTransition(connecting: false, completion: completion)
        manager.connection.stopVPNTunnel()
      }
    }
  }

  private func beginTransition(connecting: Bool, completion: @escaping (Result<Bool, Error>) -> Void) {
    let id = UUID()
    pending = PendingTransition(id: id, connecting: connecting, completion: completion)
    stateQueue.asyncAfter(deadline: .now() + 45) {
      guard self.pending?.id == id else { return }
      if connecting { self.manager?.connection.stopVPNTunnel() }
      self.finishTransition(.failure(Self.failure("Timed out waiting for the OS VPN lifecycle.")))
    }
  }

  private func statusChanged() {
    guard let pending = pending, let status = manager?.connection.status else { return }
    if pending.connecting {
      if status == .connected { finishTransition(.success(true)) }
      else if status == .disconnected || status == .invalid {
        finishTransition(.failure(Self.failure("The OS VPN provider stopped before connection completed. Check extension provisioning and provider logs.")))
      }
    } else if status == .disconnected || status == .invalid {
      finishTransition(.success(true))
    }
  }

  private func finishTransition(_ response: Result<Bool, Error>) {
    let completion = pending?.completion
    pending = nil
    completion?(response)
  }

  func transportContext() -> (NETunnelProviderSession?, String) {
    stateQueue.sync {
      let state: String
      switch manager?.connection.status ?? .invalid {
      case .connected: state = "connected"
      case .connecting, .reasserting: state = "connecting"
      case .disconnecting: state = "disconnecting"
      default: state = "disconnected"
      }
      return (manager?.connection as? NETunnelProviderSession, state)
    }
  }
}

// Go calls this synchronous protocol from its HTTP/runtime workers. Never block
// the main queue or a provider-message completion queue waiting for a response.
// The generated *Protocol is the native callback contract; the same-named
// MobileIOSRuntimeBridge class is a Go proxy, not this bridge's superclass.
final class RunnerRuntimeBridge: NSObject, MobileIOSRuntimeBridgeProtocol {
  private unowned let controller: NativeVPNController
  private let requestQueue = DispatchQueue(label: "com.p2pvpn.app.provider-requests", attributes: .concurrent)

  init(controller: NativeVPNController) { self.controller = controller }

  func request(_ message: String?, error errorPointer: NSErrorPointer) -> String {
    do {
      guard !Thread.isMainThread else {
        throw NativeVPNController.failure("Runtime requests must execute off the main queue.")
      }
      guard let message = message, let bytes = message.data(using: .utf8),
            let request = try JSONSerialization.jsonObject(with: bytes) as? [String: Any],
            let version = request["version"] as? Int, version == 1,
            let requestID = request["request_id"] as? String, !requestID.isEmpty,
            let operation = request["operation"] as? String,
            let sessionID = request["session_id"] as? String else {
        throw NativeVPNController.failure("Malformed runtime protocol v1 request.")
      }
      let (session, state) = controller.transportContext()
      if operation == "native.state" {
        let response: [String: Any] = ["version": 1, "request_id": requestID,
          "session_id": sessionID, "success": true, "result": ["state": state]]
        return String(decoding: try JSONSerialization.data(withJSONObject: response), as: UTF8.self)
      }
      guard let session = session, state == "connected" || state == "connecting" else {
        throw NativeVPNController.failure("The OS packet tunnel is not available.")
      }
      let pending = ProviderReply()
      requestQueue.async {
        guard pending.isOpen else { return }
        do {
          try session.sendProviderMessage(bytes) { data in
            if let data = data, let reply = String(data: data, encoding: .utf8) {
              pending.finish(.success(reply))
            } else {
              pending.finish(.failure(NativeVPNController.failure("The VPN provider returned no UTF-8 runtime response.")))
            }
          }
        } catch { pending.finish(.failure(error)) }
      }
      if pending.signal.wait(timeout: .now() + 5) == .timedOut {
        pending.finish(.failure(NativeVPNController.failure("The VPN provider request exceeded its five-second deadline.")))
      }
      return try pending.value().get()
    } catch {
      errorPointer?.pointee = error as NSError
      return ""
    }
  }
}

private final class ProviderReply {
  let signal = DispatchSemaphore(value: 0)
  private let lock = NSLock()
  private var response: Result<String, Error>?
  var isOpen: Bool { lock.lock(); defer { lock.unlock() }; return response == nil }
  func finish(_ value: Result<String, Error>) {
    lock.lock()
    guard response == nil else { lock.unlock(); return }
    response = value
    lock.unlock()
    signal.signal()
  }
  func value() -> Result<String, Error> {
    lock.lock(); defer { lock.unlock() }
    return response ?? .failure(NativeVPNController.failure("Missing provider response."))
  }
}
