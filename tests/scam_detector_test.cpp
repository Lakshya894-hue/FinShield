// Milestone 32: scam message detection.

#include "finshield/scam/scam_detector.hpp"

#include <algorithm>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace finshield::scam;

namespace {

void check(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

bool hasCategory(const ScamReport& report, ScamCategory category) {
    return std::any_of(report.phrases.begin(), report.phrases.end(),
        [category](const PhraseMatch& match) { return match.category == category; });
}

const LinkFinding* findLink(const ScamReport& report, const std::string& host) {
    for (const auto& link : report.links) {
        if (link.host == host) {
            return &link;
        }
    }
    return nullptr;
}

const ScamDetector& detector() {
    static const ScamDetector instance;
    return instance;
}

void testKycScam() {
    const std::string text =
        "Dear customer, your SBI account will be blocked today. KYC expired. "
        "Update immediately at http://sbi-kyc-update.xyz/login";
    const auto report = detector().analyze(text);

    check(report.verdict == Verdict::LikelyScam, "KYC scam is a likely scam.");
    check(hasCategory(report, ScamCategory::AccountThreat), "Account threat found.");
    check(hasCategory(report, ScamCategory::Urgency), "Urgency found.");

    const auto* link = findLink(report, "sbi-kyc-update.xyz");
    check(link != nullptr, "The link is found.");
    check(link->riskPoints >= 35, "A fake SBI domain is risky.");

    // Offsets point at the original text.
    for (const auto& phrase : report.phrases) {
        std::string slice = text.substr(phrase.start, phrase.length);
        std::transform(slice.begin(), slice.end(), slice.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        check(slice == phrase.phrase, "Phrase offset matches the text.");
    }
    check(text.substr(link->start, link->length) == "http://sbi-kyc-update.xyz/login",
          "Link offset matches the text.");
}

void testCollectScam() {
    const auto report = detector().analyze(
        "Congratulations! You have won Rs 25,000 cashback. "
        "Enter your UPI PIN to receive money."
    );

    check(hasCategory(report, ScamCategory::PrizeLottery), "Prize found.");
    check(hasCategory(report, ScamCategory::CollectRequest), "Receive-money trick found.");
    check(hasCategory(report, ScamCategory::CredentialRequest), "PIN request found.");
    check(report.verdict == Verdict::LikelyScam, "Collect scam is a likely scam.");
    check(report.advice.size() == 3, "One tip per category.");
}

void testDigitalArrest() {
    const auto report = detector().analyze(
        "This is CBI officer. Drugs found in your parcel. "
        "Join video call with police and install AnyDesk."
    );

    check(hasCategory(report, ScamCategory::DigitalArrest), "Digital arrest found.");
    check(hasCategory(report, ScamCategory::RemoteAccess), "Remote access found.");
    check(report.riskScore >= 80, "Very high score.");
}

void testInvestmentAndJob() {
    const auto investment = detector().analyze(
        "Join our VIP group for multibagger stock tips. Guaranteed returns of 5% daily!"
    );
    check(hasCategory(investment, ScamCategory::InvestmentScam), "Investment scam found.");
    check(investment.verdict != Verdict::Safe, "Investment scam is not safe.");

    const auto job = detector().analyze(
        "Part time job: like YouTube videos and earn daily Rs 3000. Message on Telegram."
    );
    check(hasCategory(job, ScamCategory::JobScam), "Job scam found.");
    check(job.riskScore >= 40 && job.verdict != Verdict::Safe,
          "Several job-scam phrases add up.");
}

void testSafeMessages() {
    const std::vector<std::string> safe = {
        "Rs.500 debited from A/c XX1234 on 20-12-26 to swiggy@icici. Not you? Call 1800 1234.",
        "Hi, are we still meeting for lunch at 1? I'll pay you back the 300.",
        "Your OTP is 482913. Do not share it with anyone. - HDFC Bank",
        "Never share your UPI PIN with anyone. SBI never asks for it.",
        "Pay your bill at https://www.hdfcbank.com/personal/pay",
        "I tried the hotpot place yesterday, e.g. the spicy one."
    };

    for (const auto& text : safe) {
        const auto report = detector().analyze(text);
        check(report.verdict == Verdict::Safe,
              "Should be safe (score " + std::to_string(report.riskScore) + "): " + text);
    }
}

void testWholeWords() {
    // "otp" alone is not a phrase, and "cvv" must not match inside a word.
    const auto report = detector().analyze("The cvvx code and lotteryish plans.");
    check(report.phrases.empty(), "Phrases must match whole words only.");
}

void testLinks() {
    const auto report = detector().analyze(
        "Open http://192.168.4.20/pay or bit.ly/abc123 or https://xn--hdfcbnk-9za.com "
        "or icicbank.com/login or netbanking.hdfcbank.com/login or paytm.com"
    );

    const auto* ip = findLink(report, "192.168.4.20");
    check(ip != nullptr && ip->riskPoints >= 30, "Raw IP is risky.");

    const auto* shortener = findLink(report, "bit.ly");
    check(shortener != nullptr && shortener->riskPoints >= 20, "Shortener is risky.");

    const auto* punycode = findLink(report, "xn--hdfcbnk-9za.com");
    check(punycode != nullptr && punycode->riskPoints >= 30, "Punycode is risky.");

    const auto* typo = findLink(report, "icicbank.com");
    check(typo != nullptr && typo->riskPoints >= 35, "Typo of icicibank is risky.");

    const auto* official = findLink(report, "netbanking.hdfcbank.com");
    check(official != nullptr && official->riskPoints == 0, "Official subdomain is safe.");

    const auto* paytm = findLink(report, "paytm.com");
    check(paytm != nullptr && paytm->riskPoints == 0, "Official domain is safe.");
}

void testUpiIds() {
    const auto report = detector().analyze(
        "Send the fee to refund.desk@ybl, not to me@example.com."
    );

    check(report.upiIds.size() == 1, "One UPI ID, the e-mail is skipped.");
    check(report.upiIds[0].upiId == "refund.desk@ybl", "UPI ID text.");
}

void testEmptyAndLong() {
    const auto empty = detector().analyze("");
    check(empty.riskScore == 0 && empty.verdict == Verdict::Safe, "Empty is safe.");

    std::string longText;
    for (int i = 0; i < 2000; ++i) {
        longText += "urgent kyc expired share otp you have won ";
    }
    const auto report = detector().analyze(longText);
    check(report.riskScore == 100, "Score is capped at 100.");
    check(report.advice.size() == 4, "Each category gives advice once.");
    check(report.phrases.size() == 8000, "Every occurrence is reported.");
}

} // namespace

int main() {
    const std::vector<std::pair<std::string, std::function<void()>>> tests = {
        {"KYC / account-block scam", testKycScam},
        {"Fake 'receive money' scam", testCollectScam},
        {"Digital arrest", testDigitalArrest},
        {"Investment and job scams", testInvestmentAndJob},
        {"Genuine messages stay safe", testSafeMessages},
        {"Whole-word matching", testWholeWords},
        {"Link analysis", testLinks},
        {"UPI IDs in text", testUpiIds},
        {"Empty and very long messages", testEmptyAndLong}
    };

    int passed = 0;

    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "[PASS] " << name << '\n';
            ++passed;
        }
        catch (const std::exception& error) {
            std::cout << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }

    std::cout << "\nResults: " << passed << '/' << tests.size()
              << " tests passed.\n";

    return passed == static_cast<int>(tests.size()) ? 0 : 1;
}
