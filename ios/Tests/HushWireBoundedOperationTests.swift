import XCTest

@testable import HushWireIOS

final class HushWireBoundedOperationTests: XCTestCase {
  @MainActor
  func testBlockedResolverDoesNotBlockUIAndTimesOutWithoutSpawningMoreWorkers() async {
    let worker = HushWireBoundedOperation<Int>(label: "hushwire.test.blocked-resolver")
    let release = DispatchSemaphore(value: 0)
    let started = expectation(description: "resolver started")
    let finished = expectation(description: "late resolver returned")
    defer { release.signal() }
    let job = Task {
      try await worker.run(timeout: 0.1) {
        started.fulfill()
        _ = release.wait(timeout: .now() + 5)
        finished.fulfill()
        return 42
      }
    }
    await fulfillment(of: [started], timeout: 2)
    // Reaching this assertion on MainActor while the worker is blocked proves
    // the UI executor remains available to render and stop the VPN.
    XCTAssertTrue(Thread.isMainThread)
    do {
      _ = try await job.value
      XCTFail("Expected the caller's deadline to expire")
    } catch {
      guard case HushWireBoundedOperationError.timedOut = error else {
        return XCTFail("Unexpected error: \(error)")
      }
    }
    do {
      _ = try await worker.run(timeout: 1) {
        XCTFail("Must not queue another resolver")
        return 1
      }
      XCTFail("A blocked worker must remain bounded")
    } catch {
      guard case HushWireBoundedOperationError.busy = error else {
        return XCTFail("Unexpected error: \(error)")
      }
    }
    release.signal()
    await fulfillment(of: [finished], timeout: 2)
    // A late resolver return must not resume the timed-out continuation twice.
  }

  func testSuccessfulWorkerCanBeReused() async throws {
    let worker = HushWireBoundedOperation<Int>(label: "hushwire.test.reusable-worker")
    let first = try await worker.run(timeout: 1) { 12 }
    let second = try await worker.run(timeout: 1) { 34 }
    XCTAssertEqual(first, 12)
    XCTAssertEqual(second, 34)
  }

  func testRecoveryDeadlineAllowsShortOutageButDoesNotWaitForever() {
    let policy = HushWireTunnelRecoveryPolicy.self
    XCTAssertEqual(
      policy.evaluate(silenceMilliseconds: 19_999, timeoutMilliseconds: 20_000), .healthy)
    XCTAssertEqual(
      policy.evaluate(silenceMilliseconds: 20_000, timeoutMilliseconds: 20_000), .recovering)
    XCTAssertEqual(
      policy.evaluate(silenceMilliseconds: 49_999, timeoutMilliseconds: 20_000), .recovering)
    XCTAssertEqual(
      policy.evaluate(silenceMilliseconds: 50_000, timeoutMilliseconds: 20_000), .disconnect)
    XCTAssertEqual(
      policy.evaluate(silenceMilliseconds: 6 * 3_600_000, timeoutMilliseconds: 20_000), .disconnect)
    XCTAssertEqual(policy.evaluate(silenceMilliseconds: 0, timeoutMilliseconds: 20_000), .healthy)
    XCTAssertEqual(
      policy.evaluate(silenceMilliseconds: .max, timeoutMilliseconds: .max), .recovering)
  }
}
