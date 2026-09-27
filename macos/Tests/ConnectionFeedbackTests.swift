import Foundation
import XCTest

final class ConnectionFeedbackTests: XCTestCase {
  func testTimeoutIsUnconfirmedAndCanRecover() {
    var state = HushWireConnectionFeedback()
    state.begin(now: 100)
    state.advance(.authenticating)
    state.tick(now: 144)
    XCTAssertTrue(state.isConnecting)
    XCTAssertNil(state.failure)
    state.tick(now: 145)
    XCTAssertEqual(state.phase, .unconfirmed)
    XCTAssertNotNil(state.failure)
    XCTAssertEqual(state.elapsedSeconds, 45)
    state.ready()
    XCTAssertEqual(state.phase, .ready)
    XCTAssertNil(state.failure)
  }

  func testSpecificFailureSurvivesGenericTeardownAndClear() {
    var state = HushWireConnectionFeedback()
    state.begin()
    state.fail("认证握手超时")
    state.fail("隧道停止")
    state.ready()
    state.clearLog()
    XCTAssertEqual(state.phase, .failed)
    XCTAssertEqual(state.failure, "认证握手超时")
    XCTAssertTrue(state.entries.isEmpty)
  }

  func testSystemErrorReplacesGenericFailure() {
    var state = HushWireConnectionFeedback()
    state.begin()
    state.fail("隧道未就绪便已停止")
    state.fail("System Extension 未获授权", replacingGenericFailure: true)
    XCTAssertEqual(state.failure, "System Extension 未获授权")
  }

  func testCancellationInvalidatesAttemptAndIgnoresReady() {
    var state = HushWireConnectionFeedback()
    state.begin(now: 0)
    let attempt = state.attemptID
    state.cancel()
    XCTAssertNotEqual(attempt, state.attemptID)
    state.ready()
    state.tick(now: 100)
    XCTAssertEqual(state.phase, .cancelled)
    XCTAssertNil(state.failure)
    XCTAssertFalse(state.isConnecting)
  }

  func testRetryClearsFailureButKeepsHistory() {
    var state = HushWireConnectionFeedback()
    state.begin(now: 0)
    let attempt = state.attemptID
    state.fail("握手失败")
    state.begin(now: 200)
    XCTAssertNotEqual(attempt, state.attemptID)
    XCTAssertNil(state.failure)
    XCTAssertEqual(state.phase, .validating)
    XCTAssertTrue(state.logText.contains("握手失败"))
    state.tick(now: 201)
    XCTAssertEqual(state.elapsedSeconds, 1)
  }

  func testProviderEventsDeduplicatedAndNewRunAccepted() {
    var state = HushWireConnectionFeedback()
    let event: [String: Any] = ["date": 100.0, "message": "配置解析完成"]
    state.mergeProviderEvents(["runID": "run-1", "events": [event]])
    state.record("正在连接")
    state.mergeProviderEvents(["runID": "run-1", "events": [event]])
    XCTAssertEqual(state.entries.count, 2)
    XCTAssertEqual(state.entries[0].date, Date(timeIntervalSinceReferenceDate: 100))
    state.clearLog()
    state.mergeProviderEvents(["runID": "run-1", "events": [event]])
    XCTAssertTrue(state.entries.isEmpty, "Cleared events must not reappear on polling")
    state.mergeProviderEvents(["runID": "run-2", "events": [event]])
    XCTAssertEqual(state.entries.count, 1)
  }

  func testLogBoundedAndSecretsRedacted() {
    var state = HushWireConnectionFeedback()
    for index in 0..<200 { state.record("event-\(index)") }
    XCTAssertEqual(state.entries.count, 150)
    XCTAssertEqual(state.entries.first?.message, "event-50")
    state.record("event-199")
    XCTAssertEqual(state.entries.count, 150)
    let secret = String(repeating: "A", count: 43) + "="
    state.record("private_key = \"\(secret)\"")
    state.fail("配置解析错误：\"\(secret)\"")
    XCTAssertFalse(state.logText.contains(secret))
    XCTAssertFalse(state.failure!.contains(secret))
    state.record(String(repeating: "x", count: 5000))
    XCTAssertEqual(state.entries.last?.message.count, 2000)
  }

  func testTerminalStatesDoNotTimeout() {
    var state = HushWireConnectionFeedback()
    state.begin(now: 0)
    state.ready()
    state.tick(now: 100)
    XCTAssertEqual(state.phase, .ready)
    XCTAssertNil(state.failure)
    state.fail("对端停止")
    state.tick(now: 200)
    XCTAssertEqual(state.phase, .failed)
    XCTAssertEqual(state.failure, "对端停止")
  }
}

@main
enum ConnectionFeedbackTestRunner {
  static func main() {
    let suite = ConnectionFeedbackTests.defaultTestSuite
    suite.run()
    guard let result = suite.testRun, result.executionCount == 8, result.hasSucceeded else {
      exit(1)
    }
  }
}
