"""Configurable issue-classification presets for the Comment Analyzer."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class PresetDefinition:
    key: str
    name: str
    description: str
    categories: dict[str, str]
    keywords: dict[str, list[str]]
    churn_threshold: float = 0.6
    is_builtin: bool = True
    suggested_replies: dict[str, str] = field(default_factory=dict)


TELECOM_PRESET = PresetDefinition(
    key="telecom",
    name="Telecom & ISP (Mobitel / Sri Lanka)",
    description="Telecommunications issue taxonomy tailored for mobile, broadband, billing, OTP/SMS, and SIM support (EN + Singlish).",
    churn_threshold=0.6,
    categories={
        "mobile_data": "Mobile internet, 4G/5G speeds, data quota, or home broadband/Wi-Fi dropping.",
        "coverage": "No signal, weak signal bars, dead zones, or tower outages in an area.",
        "billing": "Unexpected charges, overbilling, invoices, or refund requests.",
        "calls": "Dropped calls, inability to make or receive voice calls, or poor call audio.",
        "top_ups": "Failed recharges, missing reload balance, or voucher and payment issues.",
        "sms": "Delayed or missing text messages, SMS failures, or missing banking/app OTPs.",
        "sim_activation": "New SIM/eSIM activation, SIM replacement, or registration issues.",
        "app_access": "Cannot access the telecom self-care app, portal, or account.",
        "other": "General feedback, plan questions, spam, or anything outside the categories above.",
    },
    keywords={
        "mobile_data": [
            "data", "4g", "5g", "3g", "wifi", "wi-fi", "broadband", "internet", "speed", "slow",
            "quota", "package", "gb", "mb", "unlimited", "router", "fiber", "fibre", "connection",
            "drop", "buffering", "net", "sl", "mobitel data", "home broadband",
        ],
        "coverage": [
            "signal", "coverage", "tower", "no service", "dead zone", "outage", "bars", "area",
            "indoor", "network down", "no network", "disconnected", "colombo", "kandy", "galle",
        ],
        "billing": [
            "bill", "billing", "charge", "charged", "overbill", "invoice", "refund", "deduct",
            "deducted", "rental", "postpaid", "money", "payment", "hidden charge", "balance cut",
            "salli", "kapila",
        ],
        "calls": [
            "call", "calls", "voice", "dropped call", "ring", "ringing", "audio", "mute",
            "cannot call", "busy", "call quality", "volte", "line",
        ],
        "top_ups": [
            "reload", "top up", "topup", "top-up", "recharge", "voucher", "scratch card",
            "card", "credit", "prepaid", "load", "not received", "missing balance",
        ],
        "sms": [
            "sms", "otp", "text", "message", "verification code", "code", "bank otp", "pin",
            "delayed sms", "not receiving sms", "msg",
        ],
        "sim_activation": [
            "sim", "esim", "e-sim", "activate", "activation", "register", "registration",
            "replacement", "new sim", "blocked sim", "puk", "kyc",
        ],
        "app_access": [
            "app", "login", "log in", "portal", "self-care", "selfcare", "password", "account",
            "crash", "crashing", "sign in", "website", "error", "my mobitel", "dtac",
        ],
    },
    suggested_replies={
        "mobile_data": "We're sorry for the data speed issue you're experiencing. Please DM us your mobile number and area/location so our network team can check right away.",
        "coverage": "Thank you for alerting us about the coverage issue. Please inbox us your exact location (town/street) and number so we can escalate this to our engineering team.",
        "billing": "We apologize for the billing concern. Please send us your account/mobile number via private message so we can review the charges and assist you promptly.",
        "calls": "Sorry for the trouble with voice calls. Please DM us your number and affected area so we can run a line check for you.",
        "top_ups": "Sorry about the missing reload/recharge. Please inbox your number, amount, and transaction reference so we can verify and credit it quickly.",
        "sms": "We understand how critical OTP/SMS delivery is. Please DM us your mobile number and the service sending the OTP so we can prioritize fixing this.",
        "sim_activation": "We'd be happy to help with your SIM/eSIM activation. Please send your NIC/reference details privately via DM so our team can assist.",
        "app_access": "Sorry you're having trouble accessing the app. Please share your number and a screenshot (without passwords) via DM so we can troubleshoot.",
        "other": "Thank you for reaching out! Please send us a quick DM if you need any assistance from our team.",
    },
)

GENERAL_BUSINESS_PRESET = PresetDefinition(
    key="general_business",
    name="General Business & SaaS",
    description="Cross-industry customer feedback taxonomy for product, pricing, support, delivery, account, bugs, features, and praise.",
    churn_threshold=0.6,
    categories={
        "product": "Product quality, performance, features, or usability feedback.",
        "pricing": "Pricing, plans, billing, invoices, discounts, or refund inquiries.",
        "support": "Customer service responsiveness, attitude, or unresolved tickets.",
        "delivery": "Shipping, order fulfillment, delays, or damaged items.",
        "account": "Login, security, registration, verification, or account settings.",
        "bug": "Technical errors, crashes, broken links, or outages.",
        "feature_request": "Suggestions, new feature requests, or product improvements.",
        "praise": "Compliments, gratitude, positive reviews, or recommendations.",
        "other": "General comments, inquiries, spam, or uncategorized feedback.",
    },
    keywords={
        "product": ["quality", "product", "item", "design", "size", "material", "works", "broken", "fake", "good quality"],
        "pricing": ["price", "cost", "expensive", "cheap", "billing", "charge", "refund", "invoice", "discount", "plan", "fee", "money", "subscription"],
        "support": ["support", "service", "staff", "agent", "response", "reply", "helpline", "call center", "rude", "helpful", "ticket", "wait"],
        "delivery": ["delivery", "shipping", "courier", "late", "delay", "order", "package", "tracking", "arrived", "missing item", "damaged"],
        "account": ["account", "login", "password", "sign in", "signup", "verify", "otp", "blocked", "locked", "email", "profile"],
        "bug": ["bug", "error", "crash", "broken", "glitch", "freeze", "down", "outage", "not working", "failed", "loading", "500", "404"],
        "feature_request": ["please add", "wish", "would be great", "suggest", "suggestion", "feature", "option", "should have", "improve", "upgrade"],
        "praise": ["love", "great", "awesome", "amazing", "thank", "thanks", "best", "excellent", "good job", "super", "happy", "well done", "recommend"],
    },
    suggested_replies={
        "product": "Thank you for your feedback on our product! Please DM us with details so we can make sure you have the best experience.",
        "pricing": "Thanks for reaching out about pricing/billing. Please send us a private message with your order or account reference and we'll look into it.",
        "support": "We apologize if our support fell short. Please DM us your ticket details so a senior agent can follow up right away.",
        "delivery": "Sorry for the delivery inconvenience. Please inbox your order number so we can check the status immediately.",
        "account": "We'd be glad to help with your account. Please send us a private message (no passwords) and our team will assist.",
        "bug": "Thank you for flagging this technical issue! Please share your device/browser details via DM so our engineers can investigate.",
        "feature_request": "Love the suggestion — thank you for sharing! We've noted this for our product team.",
        "praise": "Thank you so much for the kind words! We truly appreciate your support.",
        "other": "Thank you for reaching out! Let us know via DM if we can help with anything.",
    },
)

BUILTIN_PRESETS: dict[str, PresetDefinition] = {
    TELECOM_PRESET.key: TELECOM_PRESET,
    GENERAL_BUSINESS_PRESET.key: GENERAL_BUSINESS_PRESET,
}
