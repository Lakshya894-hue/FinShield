// Milestone 32: fraud rings, pass-through accounts, mule chains,
// shared devices and lookalike payees.

#include "finshield/fraud/fraud_detection.hpp"
#include "finshield/fraud/fraud_network.hpp"

#include <algorithm>
#include <chrono>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace finshield;
using namespace finshield::fraud;

namespace {

void check(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

Timestamp minutes(std::int64_t value) {
    return Timestamp{std::chrono::minutes(value)};
}

Transaction payment(TxnId id, AccountId from, AccountId to, Paise amount,
                    Timestamp at, TxnStatus status = TxnStatus::Success) {
    Transaction transaction;
    transaction.id = id;
    transaction.senderId = from;
    transaction.receiverId = to;
    transaction.amount = amount;
    transaction.timestamp = at;
    transaction.status = status;
    return transaction;
}

bool hasRule(const FraudAssessment& assessment, FraudRule rule) {
    return std::any_of(
        assessment.triggeredRules.begin(),
        assessment.triggeredRules.end(),
        [rule](const FraudRuleHit& hit) { return hit.rule == rule; }
    );
}

// ---------------- FraudNetwork ----------------

void testRingDetection() {
    FraudNetwork network;
    network.recordTransaction(payment(1, 10, 20, 1'000, minutes(1)));
    network.recordTransaction(payment(2, 20, 30, 1'000, minutes(2)));
    check(network.ringOf(10).empty(), "No ring before the loop closes.");

    network.recordTransaction(payment(3, 30, 10, 1'000, minutes(3)));
    const auto ring = network.ringOf(20);
    check(ring == std::vector<AccountId>({10, 20, 30}), "Ring should be {10, 20, 30}.");
    check(network.rings().size() == 1, "Exactly one ring expected.");

    // A two-account back-and-forth is not a ring.
    network.recordTransaction(payment(4, 40, 50, 1'000, minutes(4)));
    network.recordTransaction(payment(5, 50, 40, 1'000, minutes(5)));
    check(network.ringOf(40).empty(), "Two accounts are below the ring size.");

    // Pending payments do not create edges.
    network.recordTransaction(payment(6, 60, 70, 1'000, minutes(6), TxnStatus::Pending));
    network.recordTransaction(payment(7, 70, 80, 1'000, minutes(7), TxnStatus::Pending));
    network.recordTransaction(payment(8, 80, 60, 1'000, minutes(8), TxnStatus::Pending));
    check(network.ringOf(60).empty(), "Held payments must not form rings.");
}

void testClosesRing() {
    FraudNetwork network;
    network.recordTransaction(payment(1, 1, 2, 1'000, minutes(1)));
    network.recordTransaction(payment(2, 2, 3, 1'000, minutes(2)));

    const auto loop = network.closesRing(3, 1);
    check(loop.has_value() && *loop == 3, "Paying 3 -> 1 closes a loop of 3.");
    check(!network.closesRing(2, 1).has_value(), "A loop of 2 is not a ring.");
    check(!network.closesRing(1, 4).has_value(), "Unknown receiver closes nothing.");
}

void testPassThrough() {
    FraudNetwork network;
    network.recordTransaction(payment(1, 100, 200, 500'000, minutes(0)));

    check(network.passThrough(payment(2, 200, 300, 450'000, minutes(10))).has_value(),
          "Forwarding 90% within 10 minutes is pass-through.");
    check(!network.passThrough(payment(3, 200, 300, 300'000, minutes(10))).has_value(),
          "Forwarding 60% is below the 80% share.");
    check(!network.passThrough(payment(4, 200, 300, 450'000, minutes(40))).has_value(),
          "Forwarding after the 30-minute window is not pass-through.");

    // Several smaller payments add up.
    network.recordTransaction(payment(5, 200, 301, 250'000, minutes(5)));
    check(network.passThrough(payment(6, 200, 302, 200'000, minutes(8))).has_value(),
          "250,000 + 200,000 of 500,000 is 90%.");

    // Small inflows are ignored.
    FraudNetwork small;
    small.recordTransaction(payment(7, 1, 2, 50'000, minutes(0)));
    check(!small.passThrough(payment(8, 2, 3, 50'000, minutes(1))).has_value(),
          "Inflows under Rs 1,000 are ignored.");
}

void testMuleChains() {
    FraudNetwork network;
    network.recordTransaction(payment(1, 1, 2, 900'000, minutes(0)));
    network.recordTransaction(payment(2, 2, 3, 850'000, minutes(5)));
    network.recordTransaction(payment(3, 3, 4, 800'000, minutes(12)));

    const auto chains = network.muleChainsFrom(1);
    check(chains.size() == 1 && chains[0].size() == 3, "One chain of 3 hops expected.");
    check(chains[0][0].to == 2 && chains[0][1].to == 3 && chains[0][2].to == 4,
          "Chain should be 1 -> 2 -> 3 -> 4.");

    // A hop that comes too late breaks the chain.
    FraudNetwork slow;
    slow.recordTransaction(payment(4, 1, 2, 900'000, minutes(0)));
    slow.recordTransaction(payment(5, 2, 3, 850'000, minutes(5)));
    slow.recordTransaction(payment(6, 3, 4, 800'000, minutes(60)));
    check(slow.muleChainsFrom(1).empty(), "A 55-minute gap is not a chain.");

    // A hop before the money arrived does not count.
    FraudNetwork early;
    early.recordTransaction(payment(7, 2, 3, 850'000, minutes(0)));
    early.recordTransaction(payment(8, 1, 2, 900'000, minutes(5)));
    early.recordTransaction(payment(9, 3, 4, 800'000, minutes(6)));
    check(early.muleChainsFrom(1).empty(), "Hops must follow each other in time.");
}

void testDeviceClusters() {
    FraudNetwork network;
    network.recordDevice(1, "device-x");
    network.recordDevice(2, "device-x");
    network.recordDevice(3, "device-y");
    check(network.deviceClusterSize(1) == 2, "Two accounts share device-x.");
    check(network.deviceClusterSize(3) == 1, "Account 3 is alone on device-y.");

    // Account 3 also logs in on device-x: all three join one cluster.
    network.recordDevice(3, "device-x");
    check(network.deviceClusterSize(3) == 3, "Cluster should grow to 3.");
    check(network.deviceCluster(2) == std::vector<AccountId>({1, 2, 3}),
          "Cluster members should be {1, 2, 3}.");
    check(network.deviceClusterSize(99) == 0, "Unknown account has no cluster.");
}

void testLookalikeMerchants() {
    FraudNetwork network;
    check(network.addVerifiedMerchant("paytm@ybl"), "First insert succeeds.");
    check(!network.addVerifiedMerchant("paytm@ybl"), "Duplicate insert fails.");
    network.addVerifiedMerchant("bigbazaar@icici");

    check(network.lookalikeMerchant("paytrn@ybl") == std::optional<std::string>("paytm@ybl"),
          "paytrn@ybl imitates paytm@ybl.");
    check(network.lookalikeMerchant("bigbazar@icici") == std::optional<std::string>("bigbazaar@icici"),
          "One missing letter is a lookalike.");
    check(!network.lookalikeMerchant("paytm@ybl").has_value(),
          "The real merchant is not a lookalike of itself.");
    check(!network.lookalikeMerchant("ravi.kumar@okaxis").has_value(),
          "An unrelated UPI ID is not a lookalike.");
    check(network.lookalikeMerchant("pay.tm@ybl") == std::optional<std::string>("paytm@ybl"),
          "An inserted dot is a lookalike.");
    check(network.lookalikeMerchant("paytm@yb1") == std::optional<std::string>("paytm@ybl"),
          "Digit 1 for letter l is a lookalike.");
    check(FraudNetwork::skeleton("PayTrn@YBL") == "paytm@ybl",
          "Skeleton folds case and rn -> m.");
}

// ---------------- Engine rules ----------------

void testEngineFraudRingRule() {
    FraudDetectionEngine engine;
    engine.record(payment(1, 10, 20, 10'000, minutes(1)));
    engine.record(payment(2, 20, 30, 10'000, minutes(20)));

    const auto closing = engine.assess(payment(3, 30, 10, 10'000, minutes(40), TxnStatus::Pending));
    check(hasRule(closing, FraudRule::FraudRing), "Closing payment should trigger Fraud Ring.");

    engine.record(payment(3, 30, 10, 10'000, minutes(40)));
    const auto later = engine.assess(payment(4, 20, 99, 10'000, minutes(80), TxnStatus::Pending));
    check(hasRule(later, FraudRule::FraudRing), "A ring member's payments should be flagged.");

    check(engine.fraudRings().size() == 1, "Engine should report one ring.");
    check(engine.networkReport(10).ring.size() == 3, "Report should list the ring.");
}

void testEnginePassThroughRule() {
    FraudDetectionEngine engine;
    engine.record(payment(1, 100, 200, 500'000, minutes(0)));

    const auto result = engine.assess(payment(2, 200, 300, 480'000, minutes(3), TxnStatus::Pending));
    check(hasRule(result, FraudRule::PassThrough), "Forwarding 96% should trigger Pass-Through.");
    check(result.riskScore >= 30, "Pass-Through adds 30 points.");
}

void testEngineSharedDeviceRule() {
    FraudDetectionEngine engine;
    engine.recordDevice(1, "farm-phone");
    engine.recordDevice(2, "farm-phone");

    check(!hasRule(engine.assess(payment(1, 1, 9, 10'000, minutes(1), TxnStatus::Pending)),
                   FraudRule::SharedDevice),
          "Two accounts on a phone is below the limit.");

    engine.recordDevice(3, "farm-phone");
    check(hasRule(engine.assess(payment(2, 1, 9, 10'000, minutes(1), TxnStatus::Pending)),
                  FraudRule::SharedDevice),
          "Three accounts on a phone should trigger Shared Device.");
}

void testEngineLookalikeRule() {
    FraudDetectionEngine engine;
    engine.addVerifiedMerchant("swiggy@icici");

    AssessmentContext fake;
    fake.receiverUpiId = "swlggy@icici";
    check(hasRule(engine.assess(payment(1, 1, 2, 10'000, minutes(1), TxnStatus::Pending), fake),
                  FraudRule::LookalikePayee),
          "swlggy@icici should be flagged.");

    AssessmentContext real;
    real.receiverUpiId = "swiggy@icici";
    check(!hasRule(engine.assess(payment(2, 1, 2, 10'000, minutes(1), TxnStatus::Pending), real),
                   FraudRule::LookalikePayee),
          "The real merchant must not be flagged.");
}

void testEngineNoNetworkNoise() {
    // Ordinary payments trigger none of the network rules.
    FraudDetectionEngine engine;
    for (TxnId id = 1; id <= 6; ++id) {
        engine.record(payment(id, 1, 100 + id, 20'000, minutes(id * 10)));
    }

    const auto result = engine.assess(payment(50, 1, 500, 20'000, minutes(100), TxnStatus::Pending));
    for (const auto rule : {FraudRule::FraudRing, FraudRule::PassThrough,
                            FraudRule::SharedDevice, FraudRule::LookalikePayee}) {
        check(!hasRule(result, rule), "Ordinary payment triggered a network rule.");
    }
}

} // namespace

int main() {
    const std::vector<std::pair<std::string, std::function<void()>>> tests = {
        {"Ring detection (Tarjan SCC)", testRingDetection},
        {"Payment that closes a ring", testClosesRing},
        {"Pass-through accounts", testPassThrough},
        {"Mule chains", testMuleChains},
        {"Device clusters (union-find)", testDeviceClusters},
        {"Lookalike merchants (BK-tree)", testLookalikeMerchants},
        {"Engine: Fraud Ring rule", testEngineFraudRingRule},
        {"Engine: Pass-Through rule", testEnginePassThroughRule},
        {"Engine: Shared Device rule", testEngineSharedDeviceRule},
        {"Engine: Lookalike Payee rule", testEngineLookalikeRule},
        {"Engine: no false alarms", testEngineNoNetworkNoise}
    };

    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        }
        catch (const std::exception& exception) {
            std::cerr << "[FAIL] " << name << ": " << exception.what() << '\n';
        }
    }

    std::cout << "\nResults: " << passed << "/" << tests.size() << " tests passed.\n";
    return passed == tests.size() ? 0 : 1;
}
