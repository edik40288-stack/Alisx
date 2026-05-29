NOISE_TERMS = {
    "countries", "country", "currencies", "currency", "languages", "locale",
    "health", "ping", "version", "validate", "captcha", "static", "public-config"
}
LOW_VALUE_FIELDS = {"phone_code", "country_code", "currency_code", "symbol", "flag", "locale"}

HIGH_VALUE_TERMS = {
    "kyc", "wallet", "account", "balance", "transaction", "withdraw", "deposit",
    "affiliate", "referral", "user", "profile", "session", "api_key", "secret",
    "document", "payment", "order", "invoice", "card", "bank"
}
SENSITIVE_FIELDS = {
    "email", "phone", "user_id", "userid", "owner_id", "account_id", "wallet_id",
    "balance", "amount", "kyc", "status", "document", "passport", "address",
    "transaction", "withdraw", "deposit", "api_key", "token", "secret", "role"
}

def noise_score(text: str) -> int:
    t = text.lower()
    return sum(20 for x in NOISE_TERMS if x in t)

def impact_score(text: str) -> int:
    t = text.lower()
    return sum(12 for x in HIGH_VALUE_TERMS if x in t)

def is_public_reference_only(paths: list[str]) -> bool:
    if not paths:
        return False
    low = 0
    for p in paths:
        parts = p.lower().replace("[", ".").replace("]", "").split(".")
        if any(x in LOW_VALUE_FIELDS for x in parts):
            low += 1
    return low == len(paths)
