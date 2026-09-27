import Foundation

enum HushWireBoundedOperationError: LocalizedError {
  case busy, timedOut

  var errorDescription: String? {
    switch self {
    case .busy: "上次域名解析尚未结束，请稍后重试；仍可断开 VPN。"
    case .timedOut: "配置或域名解析超时；请检查网络，仍可断开 VPN。"
    }
  }
}

/// A blocking OS resolver cannot be cancelled with Task.cancel(). Keep at
/// most one worker, but release its caller at a bounded deadline. A late
/// result is discarded rather than delivered to a new tunnel/profile.
final class HushWireBoundedOperation<Value: Sendable>: @unchecked Sendable {
  private let lock = NSLock()
  private var busy = false
  private let queue: DispatchQueue

  init(label: String) { queue = DispatchQueue(label: label, qos: .utility) }

  func run(
    timeout: TimeInterval,
    operation: @escaping @Sendable () throws -> Value
  ) async throws -> Value {
    try await withCheckedThrowingContinuation { continuation in
      execute(timeout: timeout, operation: operation) { continuation.resume(with: $0) }
    }
  }

  func execute(
    timeout: TimeInterval,
    operation: @escaping @Sendable () throws -> Value,
    completion: @escaping @Sendable (Result<Value, Error>) -> Void
  ) {
    lock.lock()
    guard !busy else {
      lock.unlock()
      completion(.failure(HushWireBoundedOperationError.busy))
      return
    }
    busy = true
    lock.unlock()
    let delivery = Delivery(completion)
    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) {
      delivery.finish(.failure(HushWireBoundedOperationError.timedOut))
    }
    queue.async { [self] in
      let result = Result { try operation() }
      lock.lock()
      busy = false
      lock.unlock()
      delivery.finish(result)
    }
  }

  private final class Delivery: @unchecked Sendable {
    private let lock = NSLock()
    private var completion: (@Sendable (Result<Value, Error>) -> Void)?

    init(_ completion: @escaping @Sendable (Result<Value, Error>) -> Void) {
      self.completion = completion
    }

    func finish(_ result: Result<Value, Error>) {
      lock.lock()
      let callback = completion
      completion = nil
      lock.unlock()
      callback?(result)
    }
  }
}
