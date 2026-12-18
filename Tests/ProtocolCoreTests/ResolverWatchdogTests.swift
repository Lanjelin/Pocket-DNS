import XCTest
@testable import ProtocolCore

final class ResolverWatchdogTests: XCTestCase {
    func testThreeTimeoutsWithinRollingWindowTriggerRecovery() {
        var watchdog = ResolverWatchdog()
        XCTAssertFalse(watchdog.recordTimeout(at: 0))
        XCTAssertFalse(watchdog.recordTimeout(at: 50))
        XCTAssertFalse(watchdog.recordTimeout(at: 70)) // drops t=0
        XCTAssertTrue(watchdog.recordTimeout(at: 100))
    }

    func testSuccessOrPathChangeDiscardsTimeoutEvidence() {
        var watchdog = ResolverWatchdog()
        XCTAssertFalse(watchdog.recordTimeout(at: 0))
        XCTAssertFalse(watchdog.recordTimeout(at: 1))
        watchdog.resetEvidence()
        XCTAssertFalse(watchdog.recordTimeout(at: 2))
        XCTAssertFalse(watchdog.recordTimeout(at: 3))
        XCTAssertTrue(watchdog.recordTimeout(at: 4))
    }

    func testCooldownSurvivesEvidenceResetAndDoesNotAccumulateTimeouts() {
        var watchdog = ResolverWatchdog()
        for t in [0.0, 1.0] { XCTAssertFalse(watchdog.recordTimeout(at: t)) }
        XCTAssertTrue(watchdog.recordTimeout(at: 2))
        watchdog.resetEvidence()
        for t in [250.0, 275.0, 301.0, 302.0, 303.0] {
            XCTAssertFalse(watchdog.recordTimeout(at: t))
        }
        XCTAssertTrue(watchdog.recordTimeout(at: 304))
    }
}
