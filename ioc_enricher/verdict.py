"""Deterministic verdicts from the available provider evidence."""

from enum import StrEnum

from .providers import ProviderResult

VT_MALICIOUS_THRESHOLD = 5
VT_SUSPICIOUS_THRESHOLD = 1
VT_NEGATIVE_REPUTATION = -1
VT_MIN_HARMLESS_FOR_CLEAN = 1
ABUSE_MALICIOUS_THRESHOLD = 90
ABUSE_SUSPICIOUS_THRESHOLD = 25


class Verdict(StrEnum):
    MALICIOUS = "MALICIOUS"
    SUSPICIOUS = "SUSPICIOUS"
    CLEAN = "CLEAN"
    UNKNOWN = "UNKNOWN"


def classify(vt: ProviderResult, abuse: ProviderResult) -> Verdict:
    vt_data = vt.data if vt.status == "ok" else {}
    abuse_data = abuse.data if abuse.status == "ok" else {}
    malicious = vt_data.get("malicious", 0)
    suspicious = vt_data.get("suspicious", 0)
    reputation = vt_data.get("reputation", 0)
    harmless = vt_data.get("harmless", 0)
    confidence = abuse_data.get("abuseConfidenceScore", -1)
    if malicious >= VT_MALICIOUS_THRESHOLD or confidence >= ABUSE_MALICIOUS_THRESHOLD:
        return Verdict.MALICIOUS
    if (max(malicious, suspicious) >= VT_SUSPICIOUS_THRESHOLD
            or reputation <= VT_NEGATIVE_REPUTATION or confidence >= ABUSE_SUSPICIOUS_THRESHOLD):
        return Verdict.SUSPICIOUS
    if (vt_data.get("malicious") == 0 and vt_data.get("suspicious") == 0
            and harmless >= VT_MIN_HARMLESS_FOR_CLEAN):
        return Verdict.CLEAN
    if confidence == 0 and abuse_data.get("totalReports") == 0:
        return Verdict.CLEAN
    return Verdict.UNKNOWN
