import XCTest

@testable import HushWireIOS

final class HushWireRecoveryTests: XCTestCase {
  private let sample = Date(timeIntervalSince1970: 1_000)

  private func peer(lastSeen: UInt64? = 0, stale: Bool = false) -> HushWirePeerSession {
    HushWirePeerSession(
      name: "test", txBytes: 100, rxBytes: 200, lastSeenMillisecondsAgo: lastSeen,
      endpoint: "192.0.2.1:1234", recoveryTimeoutMilliseconds: 20_000,
      isStale: stale, endpointRefreshInFlight: false
    )
  }

  private func phase(
    path: HushWireNetworkPathSnapshot.Status = .available,
    providerPath: HushWireNetworkPathSnapshot.Status = .available,
    age: TimeInterval = 0,
    required: Date? = nil,
    peers: [HushWirePeerSession]? = nil
  ) -> HushWireConnectionPhase {
    HushWireConnectionHealth.phase(
      path: .init(status: path), providerPath: .init(status: providerPath),
      providerReady: true, peers: peers ?? [peer()], sampledAt: sample,
      authenticationRequiredSince: required, now: sample.addingTimeInterval(age)
    )
  }

  func testOfflineOverridesPreviouslyHealthyVPNAndMissingStatus() {
    XCTAssertEqual(phase(path: .unavailable), .waitingForNetwork)
    XCTAssertEqual(phase(path: .requiresConnection), .waitingForNetwork)
    XCTAssertEqual(phase(providerPath: .unavailable), .waitingForNetwork)
    XCTAssertEqual(phase(path: .unavailable, age: 90), .waitingForNetwork)
  }

  func testExpiredReportCannotClaimConnectedOrKeepOldOfflineState() {
    XCTAssertEqual(phase(age: 5), .connected)
    XCTAssertEqual(phase(age: 5.01), .checkingConnection)
    XCTAssertEqual(phase(providerPath: .unavailable, age: 90), .checkingConnection)
    XCTAssertEqual(phase(age: -1), .checkingConnection)
    XCTAssertEqual(phase(peers: []), .checkingConnection)
  }

  func testRestoredNetworkRequiresNewAuthenticatedTraffic() {
    let restored = sample.addingTimeInterval(-2)
    XCTAssertEqual(phase(required: restored, peers: [peer(lastSeen: 3_000)]), .recovering)
    XCTAssertEqual(phase(required: restored, peers: [peer(lastSeen: 1_000)]), .connected)
    XCTAssertEqual(phase(required: sample.addingTimeInterval(1)), .recovering)
  }

  func testPeerAgeContinuesAdvancingBetweenReports() {
    XCTAssertEqual(phase(age: 1, peers: [peer(lastSeen: 18_000)]), .connected)
    XCTAssertEqual(phase(age: 2, peers: [peer(lastSeen: 18_000)]), .recovering)
    XCTAssertEqual(phase(peers: [peer(lastSeen: nil)]), .recovering)
    XCTAssertEqual(phase(peers: [peer(stale: true)]), .recovering)
  }

  func testInitialUnknownPathDoesNotInventAnOutage() {
    XCTAssertEqual(phase(path: .unknown), .connected)
    XCTAssertEqual(
      HushWireConnectionHealth.phase(
        path: .init(), providerPath: nil, providerReady: true, peers: [peer()],
        sampledAt: nil, authenticationRequiredSince: nil, now: sample
      ), .checkingConnection
    )
  }

  func testRecoveryDiagnosticsRoundTripPreservesRunIdentityAndCounters() throws {
    var diagnostics = HushWireRecoveryDiagnostics()
    diagnostics.recordHandshake(at: sample)
    diagnostics.recordHandshake(at: sample.addingTimeInterval(30))
    diagnostics.recordRebind(succeeded: false, silenceMilliseconds: 20_000)
    diagnostics.recordRebind(succeeded: true, silenceMilliseconds: 40_000)
    let decoded = try JSONDecoder().decode(
      HushWireRecoveryDiagnostics.self, from: JSONEncoder().encode(diagnostics)
    )
    XCTAssertEqual(decoded, diagnostics)
    XCTAssertEqual(decoded.handshakeCount, 2)
    XCTAssertEqual(decoded.udpRebindAttempts, 2)
    XCTAssertEqual(decoded.udpRebindFailures, 1)
    XCTAssertEqual(decoded.lastHandshakeAt, sample.addingTimeInterval(30))
    XCTAssertNotEqual(HushWireRecoveryDiagnostics().runID, diagnostics.runID)
    XCTAssertEqual(HushWireRecoveryDiagnostics().handshakeCount, 0)
  }

  func testPathChangesAreDeduplicatedAndEventStorageIsBounded() {
    var diagnostics = HushWireRecoveryDiagnostics()
    let cellular = HushWireNetworkPathSnapshot(status: .available, interfaces: ["蜂窝"])
    XCTAssertTrue(diagnostics.recordPath(cellular))
    XCTAssertEqual(diagnostics.pathChangeCount, 0)  // Initial observation is not a transition.
    XCTAssertFalse(diagnostics.recordPath(cellular))
    XCTAssertTrue(diagnostics.recordPath(.init(status: .unavailable)))
    XCTAssertTrue(diagnostics.recordPath(cellular))
    XCTAssertEqual(diagnostics.pathChangeCount, 2)
    for index in 0..<100 { diagnostics.record("event \(index)") }
    XCTAssertEqual(diagnostics.events.count, 30)
    XCTAssertEqual(diagnostics.events.first?.message, "event 70")
    XCTAssertEqual(diagnostics.events.last?.message, "event 99")
  }
}
