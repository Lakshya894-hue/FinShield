#pragma once

// Milestone 32: scam message detection.
//
// Scans an SMS or chat message for the language, links and UPI IDs used in
// common Indian payment scams.
//
//   Aho-Corasick - every scam phrase found in one pass over the text
//   BKTree       - link domains that imitate a bank's official domain
//
// Positions are byte offsets into the original text, so a UI can highlight
// exactly the words that were matched.

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "finshield/dsa/aho_corasick.hpp"
#include "finshield/dsa/bk_tree.hpp"

namespace finshield::scam {

enum class ScamCategory {
    CredentialRequest,   // asks for OTP, UPI PIN, CVV, password
    CollectRequest,      // "enter your PIN to receive money"
    RemoteAccess,        // AnyDesk, TeamViewer, screen sharing
    DigitalArrest,       // fake police, CBI, customs, parcel seized
    AccountThreat,       // KYC expired, account blocked
    BillDisconnection,   // electricity cut tonight
    PrizeLottery,        // you have won
    RefundCashback,      // refund pending, claim cashback
    InvestmentScam,      // guaranteed returns, stock tips
    JobScam,             // part-time job, like videos and earn
    Urgency              // within 24 hours, immediately
};

enum class Verdict {
    Safe,
    Suspicious,
    LikelyScam
};

struct PhraseMatch {
    std::string phrase;
    ScamCategory category{};
    std::size_t start = 0;
    std::size_t length = 0;
};

struct LinkFinding {
    std::string url;
    std::string host;
    std::size_t start = 0;
    std::size_t length = 0;
    int riskPoints = 0;
    std::vector<std::string> reasons;
};

struct UpiMention {
    std::string upiId;
    std::size_t start = 0;
    std::size_t length = 0;
};

struct ScamReport {
    int riskScore = 0;
    Verdict verdict = Verdict::Safe;
    std::vector<PhraseMatch> phrases;
    std::vector<LinkFinding> links;
    std::vector<UpiMention> upiIds;
    // One plain-language tip per category found.
    std::vector<std::string> advice;
};

class ScamDetector {
public:
    ScamDetector();

    ScamDetector(const ScamDetector&) = delete;
    ScamDetector& operator=(const ScamDetector&) = delete;

    // Analyse a message. Safe to call from several threads at once.
    ScamReport analyze(std::string_view text) const;

    std::size_t phraseCount() const noexcept;

    // Risk points one category contributes (counted once per message).
    static int categoryPoints(ScamCategory category) noexcept;

private:
    struct PhraseInfo {
        ScamCategory category;
    };

    std::vector<LinkFinding> findLinks(std::string_view text) const;
    void assessLink(LinkFinding& link) const;

    dsa::AhoCorasick phrases_;
    std::vector<std::pair<std::string, PhraseInfo>> phraseTable_;

    // Second-level labels of official domains (sbi, hdfcbank, ...).
    dsa::BKTree officialLabels_;
};

const char* toString(ScamCategory category) noexcept;

// Stable snake_case code for APIs, e.g. "credential_request".
const char* toCode(ScamCategory category) noexcept;
const char* toString(Verdict verdict) noexcept;

// Plain-language advice for a category.
const char* adviceFor(ScamCategory category) noexcept;

} // namespace finshield::scam
