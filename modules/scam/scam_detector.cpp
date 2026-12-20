#include "finshield/scam/scam_detector.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <map>
#include <set>
#include <stdexcept>
#include <utility>

namespace finshield::scam {

namespace {

using Phrase = std::pair<const char*, ScamCategory>;

// Lower-case, single-spaced phrases. Grouped by the scam they belong to.
constexpr std::array scamPhrases = {
    // Asking for secrets. Banks never ask for these.
    Phrase{"share otp", ScamCategory::CredentialRequest},
    Phrase{"share the otp", ScamCategory::CredentialRequest},
    Phrase{"share your otp", ScamCategory::CredentialRequest},
    Phrase{"tell the otp", ScamCategory::CredentialRequest},
    Phrase{"send the otp", ScamCategory::CredentialRequest},
    Phrase{"otp received on your", ScamCategory::CredentialRequest},
    Phrase{"share upi pin", ScamCategory::CredentialRequest},
    Phrase{"share your upi pin", ScamCategory::CredentialRequest},
    Phrase{"share your pin", ScamCategory::CredentialRequest},
    Phrase{"enter your upi pin", ScamCategory::CredentialRequest},
    Phrase{"cvv", ScamCategory::CredentialRequest},
    Phrase{"net banking password", ScamCategory::CredentialRequest},
    Phrase{"share your password", ScamCategory::CredentialRequest},

    // You never need your UPI PIN to receive money.
    Phrase{"to receive money", ScamCategory::CollectRequest},
    Phrase{"to receive the money", ScamCategory::CollectRequest},
    Phrase{"to receive payment", ScamCategory::CollectRequest},
    Phrase{"to receive the payment", ScamCategory::CollectRequest},
    Phrase{"approve the request", ScamCategory::CollectRequest},
    Phrase{"accept the request", ScamCategory::CollectRequest},
    Phrase{"enter pin to receive", ScamCategory::CollectRequest},
    Phrase{"scan to receive", ScamCategory::CollectRequest},
    Phrase{"scan this qr to receive", ScamCategory::CollectRequest},

    // Remote-access apps give the caller control of the phone.
    Phrase{"anydesk", ScamCategory::RemoteAccess},
    Phrase{"teamviewer", ScamCategory::RemoteAccess},
    Phrase{"quicksupport", ScamCategory::RemoteAccess},
    Phrase{"rustdesk", ScamCategory::RemoteAccess},
    Phrase{"screen share", ScamCategory::RemoteAccess},
    Phrase{"screen sharing", ScamCategory::RemoteAccess},
    Phrase{"install this app", ScamCategory::RemoteAccess},
    Phrase{"download this app", ScamCategory::RemoteAccess},
    Phrase{"install the apk", ScamCategory::RemoteAccess},

    // "Digital arrest": fake officials on a video call.
    Phrase{"digital arrest", ScamCategory::DigitalArrest},
    Phrase{"cbi officer", ScamCategory::DigitalArrest},
    Phrase{"narcotics", ScamCategory::DigitalArrest},
    Phrase{"parcel seized", ScamCategory::DigitalArrest},
    Phrase{"drugs found in your parcel", ScamCategory::DigitalArrest},
    Phrase{"customs department", ScamCategory::DigitalArrest},
    Phrase{"money laundering case", ScamCategory::DigitalArrest},
    Phrase{"arrest warrant", ScamCategory::DigitalArrest},
    Phrase{"you are under investigation", ScamCategory::DigitalArrest},
    Phrase{"video call with police", ScamCategory::DigitalArrest},

    // Account and KYC threats.
    Phrase{"kyc expired", ScamCategory::AccountThreat},
    Phrase{"kyc update", ScamCategory::AccountThreat},
    Phrase{"update your kyc", ScamCategory::AccountThreat},
    Phrase{"kyc pending", ScamCategory::AccountThreat},
    Phrase{"account will be blocked", ScamCategory::AccountThreat},
    Phrase{"account has been blocked", ScamCategory::AccountThreat},
    Phrase{"account will be suspended", ScamCategory::AccountThreat},
    Phrase{"account suspended", ScamCategory::AccountThreat},
    Phrase{"pan card not linked", ScamCategory::AccountThreat},
    Phrase{"aadhaar not linked", ScamCategory::AccountThreat},
    Phrase{"sim will be blocked", ScamCategory::AccountThreat},
    Phrase{"aapka account band", ScamCategory::AccountThreat},

    // Fake electricity disconnection.
    Phrase{"electricity will be disconnected", ScamCategory::BillDisconnection},
    Phrase{"power will be disconnected", ScamCategory::BillDisconnection},
    Phrase{"electricity connection will be", ScamCategory::BillDisconnection},
    Phrase{"bill was not updated", ScamCategory::BillDisconnection},
    Phrase{"bill not updated", ScamCategory::BillDisconnection},
    Phrase{"contact electricity officer", ScamCategory::BillDisconnection},

    // Prizes and lotteries.
    Phrase{"you have won", ScamCategory::PrizeLottery},
    Phrase{"lottery", ScamCategory::PrizeLottery},
    Phrase{"lucky draw", ScamCategory::PrizeLottery},
    Phrase{"prize money", ScamCategory::PrizeLottery},
    Phrase{"claim your prize", ScamCategory::PrizeLottery},
    Phrase{"selected as winner", ScamCategory::PrizeLottery},
    Phrase{"kbc", ScamCategory::PrizeLottery},

    // Refunds and cashback.
    Phrase{"refund pending", ScamCategory::RefundCashback},
    Phrase{"claim refund", ScamCategory::RefundCashback},
    Phrase{"claim your refund", ScamCategory::RefundCashback},
    Phrase{"claim cashback", ScamCategory::RefundCashback},
    Phrase{"income tax refund", ScamCategory::RefundCashback},
    Phrase{"excess payment", ScamCategory::RefundCashback},

    // Investment and stock-tip scams.
    Phrase{"guaranteed return", ScamCategory::InvestmentScam},
    Phrase{"guaranteed returns", ScamCategory::InvestmentScam},
    Phrase{"assured return", ScamCategory::InvestmentScam},
    Phrase{"double your money", ScamCategory::InvestmentScam},
    Phrase{"multibagger", ScamCategory::InvestmentScam},
    Phrase{"risk free return", ScamCategory::InvestmentScam},
    Phrase{"stock tips", ScamCategory::InvestmentScam},
    Phrase{"insider tip", ScamCategory::InvestmentScam},
    Phrase{"100% profit", ScamCategory::InvestmentScam},
    Phrase{"daily profit", ScamCategory::InvestmentScam},

    // Task-based job scams.
    Phrase{"part time job", ScamCategory::JobScam},
    Phrase{"part-time job", ScamCategory::JobScam},
    Phrase{"work from home", ScamCategory::JobScam},
    Phrase{"like videos", ScamCategory::JobScam},
    Phrase{"like youtube videos", ScamCategory::JobScam},
    Phrase{"rate hotels", ScamCategory::JobScam},
    Phrase{"prepaid task", ScamCategory::JobScam},
    Phrase{"telegram task", ScamCategory::JobScam},
    Phrase{"earn daily", ScamCategory::JobScam},

    // Pressure to act before thinking.
    Phrase{"within 24 hours", ScamCategory::Urgency},
    Phrase{"immediately", ScamCategory::Urgency},
    Phrase{"urgent", ScamCategory::Urgency},
    Phrase{"act now", ScamCategory::Urgency},
    Phrase{"last chance", ScamCategory::Urgency},
    Phrase{"today itself", ScamCategory::Urgency},
    Phrase{"turant", ScamCategory::Urgency}
};

// Official domains of brands that scammers impersonate.
constexpr std::array<const char*, 18> officialDomains = {
    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com",
    "axisbank.com", "kotak.com", "paytm.com", "phonepe.com",
    "google.com", "npci.org.in", "bhimupi.org.in", "rbi.org.in",
    "incometax.gov.in", "uidai.gov.in", "epfindia.gov.in", "irctc.co.in",
    "india.gov.in", "cybercrime.gov.in"
};

// Brand words that, in a non-official domain, signal impersonation.
constexpr std::array<const char*, 16> brandWords = {
    "sbi", "hdfc", "icici", "axis", "kotak", "paytm", "phonepe", "gpay",
    "googlepay", "npci", "bhim", "rbi", "incometax", "uidai", "aadhaar", "irctc"
};

constexpr std::array<const char*, 11> shortenerHosts = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly",
    "rb.gy", "shorturl.at", "tiny.cc", "ow.ly", "rebrand.ly"
};

constexpr std::array<const char*, 14> riskyTopLevelDomains = {
    "xyz", "top", "click", "buzz", "icu", "monster", "live", "shop",
    "online", "site", "club", "work", "loan", "info"
};

std::string toLower(std::string_view text) {
    std::string lower(text);
    for (char& character : lower) {
        character = static_cast<char>(
            std::tolower(static_cast<unsigned char>(character))
        );
    }
    return lower;
}

bool isWordCharacter(char character) {
    return std::isalnum(static_cast<unsigned char>(character)) != 0;
}

bool endsWith(const std::string& text, const std::string& suffix) {
    return text.size() >= suffix.size() &&
           text.compare(text.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// "Do not share your OTP" is advice, not a request: skip a credential or
// remote-access phrase directly preceded by a negation.
bool negated(const std::string& lower, std::size_t start) {
    const std::size_t from = start >= 16 ? start - 16 : 0;
    const std::string before = lower.substr(from, start - from);

    for (const char* negation : {"not ", "never ", "don't ", "dont ", "do not "}) {
        if (before.find(negation) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool isIpv4(const std::string& host) {
    int parts = 0;
    std::size_t digits = 0;

    for (const char character : host) {
        if (character == '.') {
            if (digits == 0 || digits > 3) {
                return false;
            }
            ++parts;
            digits = 0;
        }
        else if (std::isdigit(static_cast<unsigned char>(character))) {
            ++digits;
        }
        else {
            return false;
        }
    }

    return parts == 3 && digits >= 1 && digits <= 3;
}

// Split host into labels.
std::vector<std::string> labelsOf(const std::string& host) {
    std::vector<std::string> labels;
    std::size_t start = 0;

    while (start <= host.size()) {
        const auto dot = host.find('.', start);
        const auto end = dot == std::string::npos ? host.size() : dot;
        labels.push_back(host.substr(start, end - start));
        if (dot == std::string::npos) {
            break;
        }
        start = dot + 1;
    }

    return labels;
}

// The label a person reads as the site's name: "hdfcbank" in
// netbanking.hdfcbank.com, "sbi" in retail.sbi.co.in.
std::string registrableLabel(const std::string& host) {
    const auto labels = labelsOf(host);

    if (labels.size() < 2) {
        return host;
    }

    const std::string& secondLast = labels[labels.size() - 2];
    const bool compoundSuffix =
        labels.size() >= 3 &&
        (secondLast == "co" || secondLast == "org" ||
         secondLast == "gov" || secondLast == "net" || secondLast == "ac");

    return compoundSuffix ? labels[labels.size() - 3] : secondLast;
}

// Characters that may surround a token without being part of it.
bool isTrimCharacter(char character) {
    switch (character) {
        case '.': case ',': case '!': case '?': case ';': case ':':
        case ')': case '(': case '[': case ']': case '{': case '}':
        case '"': case '\'': case '<': case '>':
            return true;
        default:
            return false;
    }
}

struct Token {
    std::size_t start;
    std::size_t length;
};

// Whitespace-separated tokens with surrounding punctuation trimmed.
std::vector<Token> tokenize(std::string_view text) {
    std::vector<Token> tokens;
    std::size_t index = 0;

    while (index < text.size()) {
        while (index < text.size() &&
               std::isspace(static_cast<unsigned char>(text[index]))) {
            ++index;
        }

        std::size_t start = index;
        while (index < text.size() &&
               !std::isspace(static_cast<unsigned char>(text[index]))) {
            ++index;
        }
        std::size_t end = index;

        while (start < end && isTrimCharacter(text[start])) {
            ++start;
        }
        while (end > start && isTrimCharacter(text[end - 1])) {
            --end;
        }

        if (end > start) {
            tokens.push_back({start, end - start});
        }
    }

    return tokens;
}

// handle@bank with no dot after '@' (a dot would make it an e-mail).
bool looksLikeUpiId(const std::string& lower) {
    const auto at = lower.find('@');
    if (at == std::string::npos || lower.find('@', at + 1) != std::string::npos) {
        return false;
    }

    const std::string handle = lower.substr(0, at);
    const std::string bank = lower.substr(at + 1);

    if (handle.size() < 3 || handle.size() > 50 ||
        bank.size() < 2 || bank.size() > 30 ||
        !std::isalnum(static_cast<unsigned char>(handle.front()))) {
        return false;
    }

    for (const char character : handle) {
        if (!std::isalnum(static_cast<unsigned char>(character)) &&
            character != '.' && character != '_' && character != '-') {
            return false;
        }
    }

    return std::all_of(bank.begin(), bank.end(), [](char character) {
        return std::isalpha(static_cast<unsigned char>(character)) != 0;
    });
}

// Host part of a link-like token, or "" if the token is not a link.
std::string hostOf(const std::string& lower) {
    std::string rest = lower;
    bool explicitLink = false;

    for (const char* scheme : {"https://", "http://"}) {
        const std::string prefix(scheme);
        if (rest.compare(0, prefix.size(), prefix) == 0) {
            rest = rest.substr(prefix.size());
            explicitLink = true;
            break;
        }
    }

    if (rest.compare(0, 4, "www.") == 0) {
        explicitLink = true;
    }

    const auto hostEnd = rest.find_first_of("/?#:");
    const std::string host = rest.substr(0, hostEnd);

    if (host.empty() || host.find('@') != std::string::npos ||
        host.find('.') == std::string::npos) {
        return "";
    }

    if (explicitLink || isIpv4(host)) {
        return host;
    }

    // A bare "example.com": the last label must be 2-24 letters and some
    // label must contain a letter, so "Rs.500" and "e.g" are not links.
    const auto labels = labelsOf(host);
    const std::string& topLevel = labels.back();

    if (topLevel.size() < 2 || topLevel.size() > 24 ||
        !std::all_of(topLevel.begin(), topLevel.end(), [](char c) {
            return std::isalpha(static_cast<unsigned char>(c)) != 0;
        })) {
        return "";
    }

    for (const auto& label : labels) {
        if (label.empty()) {
            return "";
        }
    }

    return host;
}

} // namespace


ScamDetector::ScamDetector() {
    for (const auto& [phrase, category] : scamPhrases) {
        if (phrases_.addPattern(phrase)) {
            phraseTable_.push_back({phrase, PhraseInfo{category}});
        }
    }
    phrases_.build();

    std::sort(phraseTable_.begin(), phraseTable_.end(),
        [](const auto& first, const auto& second) {
            return first.first < second.first;
        });

    for (const char* domain : officialDomains) {
        officialLabels_.insert(registrableLabel(domain));
    }
}

std::size_t ScamDetector::phraseCount() const noexcept {
    return phraseTable_.size();
}

int ScamDetector::categoryPoints(ScamCategory category) noexcept {
    switch (category) {
        case ScamCategory::CredentialRequest: return 40;
        case ScamCategory::CollectRequest:    return 35;
        case ScamCategory::RemoteAccess:      return 40;
        case ScamCategory::DigitalArrest:     return 40;
        case ScamCategory::AccountThreat:     return 25;
        case ScamCategory::BillDisconnection: return 30;
        case ScamCategory::PrizeLottery:      return 25;
        case ScamCategory::RefundCashback:    return 20;
        case ScamCategory::InvestmentScam:    return 30;
        case ScamCategory::JobScam:           return 25;
        case ScamCategory::Urgency:           return 10;
    }
    return 0;
}


// =====================================================
// Links
// =====================================================

void ScamDetector::assessLink(LinkFinding& link) const {
    const std::string& host = link.host;

    const auto add = [&](int points, std::string reason) {
        link.riskPoints += points;
        link.reasons.push_back(std::move(reason));
    };

    bool official = false;
    for (const char* domain : officialDomains) {
        const std::string officialDomain(domain);
        if (host == officialDomain || endsWith(host, "." + officialDomain)) {
            official = true;
            break;
        }
    }

    if (official) {
        return;
    }

    if (isIpv4(host)) {
        add(30, "Uses a raw IP address instead of a website name.");
    }

    if (host.find("xn--") != std::string::npos) {
        add(30, "Uses an encoded (punycode) domain that can hide look-alike letters.");
    }

    for (const char* shortener : shortenerHosts) {
        if (host == shortener) {
            add(20, "A shortened link hides where it really goes.");
            break;
        }
    }

    const std::string topLevel = labelsOf(host).back();
    for (const char* risky : riskyTopLevelDomains) {
        if (topLevel == risky) {
            add(10, "Ends in ." + topLevel + ", a domain ending often used for throwaway scam sites.");
            break;
        }
    }

    bool impersonates = false;
    for (const char* brand : brandWords) {
        if (host.find(brand) != std::string::npos) {
            add(35, std::string("Uses the name \"") + brand +
                "\" but is not that organisation's official website.");
            impersonates = true;
            break;
        }
    }

    // A domain one or two letters away from an official one
    // (hdfcbnak.com, icicbank.com), unless already flagged above.
    const std::string label = registrableLabel(host);
    if (!impersonates && label.size() >= 3) {
        const std::size_t allowed = label.size() >= 6 ? 2 : 1;
        for (const auto& match : officialLabels_.search(label, allowed)) {
            if (match.distance > 0) {
                add(35, "Looks like \"" + match.value +
                    "\", a real bank or payment brand, but is spelled differently.");
                break;
            }
        }
    }

    if (link.url.compare(0, 7, "http://") == 0) {
        add(5, "The link is not encrypted (http, not https).");
    }

    link.riskPoints = std::min(link.riskPoints, 60);
}

std::vector<LinkFinding> ScamDetector::findLinks(std::string_view text) const {
    std::vector<LinkFinding> links;

    for (const auto& token : tokenize(text)) {
        const std::string original(text.substr(token.start, token.length));
        const std::string lower = toLower(original);
        const std::string host = hostOf(lower);

        if (host.empty()) {
            continue;
        }

        LinkFinding link;
        link.url = lower;
        link.host = host;
        link.start = token.start;
        link.length = token.length;
        assessLink(link);
        links.push_back(std::move(link));
    }

    return links;
}


// =====================================================
// Analyse
// =====================================================

ScamReport ScamDetector::analyze(std::string_view text) const {
    ScamReport report;

    const std::string lower = toLower(text);

    // 1. Phrases: one Aho-Corasick pass finds every pattern at once.
    std::set<ScamCategory> categories;

    for (const auto& match : phrases_.search(lower)) {
        const std::size_t end = match.position + match.pattern.size();

        // Whole words only: "otp" must not match inside "hotpot".
        const bool startsWord =
            match.position == 0 || !isWordCharacter(lower[match.position - 1]);
        const bool endsWord =
            end >= lower.size() || !isWordCharacter(lower[end]);

        if (!startsWord || !endsWord) {
            continue;
        }

        const auto entry = std::lower_bound(
            phraseTable_.begin(), phraseTable_.end(), match.pattern,
            [](const auto& item, const std::string& key) { return item.first < key; }
        );

        if (entry == phraseTable_.end() || entry->first != match.pattern) {
            continue;
        }

        const ScamCategory category = entry->second.category;

        if ((category == ScamCategory::CredentialRequest ||
             category == ScamCategory::RemoteAccess) &&
            negated(lower, match.position)) {
            continue;
        }

        report.phrases.push_back({
            match.pattern, category, match.position, match.pattern.size()
        });
        categories.insert(category);
    }

    // 2. Links and 3. UPI IDs.
    report.links = findLinks(text);

    for (const auto& token : tokenize(text)) {
        const std::string candidate = toLower(text.substr(token.start, token.length));
        if (looksLikeUpiId(candidate)) {
            report.upiIds.push_back({candidate, token.start, token.length});
        }
    }

    // Score: each category counts once, plus 10 for every further
    // distinct phrase of that category (at most +20), plus risky links.
    std::map<ScamCategory, std::set<std::string>> distinctPhrases;
    for (const auto& phrase : report.phrases) {
        distinctPhrases[phrase.category].insert(phrase.phrase);
    }

    int score = 0;
    for (const auto category : categories) {
        const int extra = static_cast<int>(distinctPhrases[category].size()) - 1;
        score += categoryPoints(category) + std::min(extra * 10, 20);
        report.advice.push_back(adviceFor(category));
    }

    bool riskyLink = false;
    for (const auto& link : report.links) {
        score += link.riskPoints;
        riskyLink = riskyLink || link.riskPoints > 0;
    }

    if (riskyLink) {
        report.advice.push_back(
            "Do not open links in unexpected messages. Type your bank's "
            "address yourself or use its official app."
        );
    }

    report.riskScore = std::min(score, 100);
    report.verdict = report.riskScore >= 50 ? Verdict::LikelyScam
                   : report.riskScore >= 20 ? Verdict::Suspicious
                                            : Verdict::Safe;

    return report;
}


// =====================================================
// Names and advice
// =====================================================

const char* toString(ScamCategory category) noexcept {
    switch (category) {
        case ScamCategory::CredentialRequest: return "Asks for OTP / PIN / password";
        case ScamCategory::CollectRequest:    return "Fake 'receive money' request";
        case ScamCategory::RemoteAccess:      return "Remote-access app";
        case ScamCategory::DigitalArrest:     return "Fake police / 'digital arrest'";
        case ScamCategory::AccountThreat:     return "KYC or account-block threat";
        case ScamCategory::BillDisconnection: return "Fake electricity disconnection";
        case ScamCategory::PrizeLottery:      return "Prize or lottery";
        case ScamCategory::RefundCashback:    return "Refund or cashback bait";
        case ScamCategory::InvestmentScam:    return "Investment or stock-tip scam";
        case ScamCategory::JobScam:           return "Task-based job scam";
        case ScamCategory::Urgency:           return "Pressure to act fast";
    }
    return "Unknown";
}

const char* toCode(ScamCategory category) noexcept {
    switch (category) {
        case ScamCategory::CredentialRequest: return "credential_request";
        case ScamCategory::CollectRequest:    return "collect_request";
        case ScamCategory::RemoteAccess:      return "remote_access";
        case ScamCategory::DigitalArrest:     return "digital_arrest";
        case ScamCategory::AccountThreat:     return "account_threat";
        case ScamCategory::BillDisconnection: return "bill_disconnection";
        case ScamCategory::PrizeLottery:      return "prize_lottery";
        case ScamCategory::RefundCashback:    return "refund_cashback";
        case ScamCategory::InvestmentScam:    return "investment_scam";
        case ScamCategory::JobScam:           return "job_scam";
        case ScamCategory::Urgency:           return "urgency";
    }
    return "unknown";
}

const char* toString(Verdict verdict) noexcept {
    switch (verdict) {
        case Verdict::Safe:       return "Safe";
        case Verdict::Suspicious: return "Suspicious";
        case Verdict::LikelyScam: return "Likely scam";
    }
    return "Unknown";
}

const char* adviceFor(ScamCategory category) noexcept {
    switch (category) {
        case ScamCategory::CredentialRequest:
            return "Banks and UPI apps never ask for your OTP, UPI PIN, CVV or password. Never share them.";
        case ScamCategory::CollectRequest:
            return "You never need to enter your UPI PIN or scan a QR code to receive money. Entering your PIN always sends money.";
        case ScamCategory::RemoteAccess:
            return "Never install AnyDesk, TeamViewer or any app a caller asks for. It lets them control your phone and banking apps.";
        case ScamCategory::DigitalArrest:
            return "There is no such thing as a 'digital arrest'. Police and CBI never demand money on a call. Hang up and call 1930.";
        case ScamCategory::AccountThreat:
            return "Banks do not block accounts over SMS. Update KYC only in your bank's official app or branch.";
        case ScamCategory::BillDisconnection:
            return "Electricity boards do not message personal numbers to cut power tonight. Check your bill on the official website.";
        case ScamCategory::PrizeLottery:
            return "You cannot win a lottery you did not enter. Never pay a 'fee' to claim a prize.";
        case ScamCategory::RefundCashback:
            return "Real refunds arrive by themselves. You never need to click a link, pay, or enter a PIN to receive one.";
        case ScamCategory::InvestmentScam:
            return "No real investment guarantees returns. Check the adviser is SEBI-registered before investing.";
        case ScamCategory::JobScam:
            return "Jobs that pay for likes or reviews and then ask you to 'invest' in tasks are scams. Real employers never ask you to pay.";
        case ScamCategory::Urgency:
            return "Scammers rush you so you do not stop to check. Take your time; a real bank will wait.";
    }
    return "";
}

} // namespace finshield::scam
