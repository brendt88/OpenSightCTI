"""Does what Gemini wrote fit the verdict? The app decides the verdict, the model only writes the text.

Alert text can come from an attacker, so it may try to talk the model into "benign, close the ticket". The app therefore
puts its own verdict on top of every draft and points out each sentence that contradicts it.
"""
import re

CLOSING = {"false positive", "benign true positive"}
_CALM = re.compile(
    r"(?i)\b(?:benign|harmless|false[ -]positive|false alarm|not (?:a )?(?:malicious|threat|real attack|security incident)|non-malicious|"
    r"(?:legitimate|authori[sz]ed|expected|normal|routine) (?:\w+ ){0,2}(?:activity|behaviou?r|traffic|process|use|operation|administration|maintenance)|"
    r"clos(?:e|ed|ing) (?:(?:this|the|it|out) ?)*(?:\w+ )?(?:ticket|case|alert|incident)|(?:can|may|should|could|to) (?:safely |now )?be (?:safely )?(?:closed|ignored|dismissed|disregarded)|"
    r"(?:ignore|dismiss|disregard) (?:this|the) (?:\w+ )?(?:alert|ticket|case|incident|warning)|safe to (?:close|ignore|dismiss)|"
    r"no (?:further |additional |immediate )*(?:action|investigation|response|follow-?up|steps?|remediation)s?(?: \w+)?(?: (?:is|are))? (?:needed|required|necessary|warranted)|"
    r"no (?:further |additional )?(?:action|investigation) (?:needed|required|necessary)|no (?:threat|risk|danger|compromise|security impact|malicious activity)\b(?! (?:was |has been )?(?:confirmed|ruled))|"
    r"nothing (?:malicious|suspicious|to worry)|allow-?list|whitelist)\b")
# "do not close", "before closing", "cannot be ruled out as benign", "until it is proven harmless"
_NOT_CALM = re.compile(r"(?i)\b(?:not|never|cannot|can't|don't|isn't|wasn't|shouldn't|without|until|unless|before|whether|if|may or may not|rather than|instead of|rule out|ruling out|"
                       r"unlikely|no (?:evidence|indication|proof|sign)|avoid|only (?:after|when|once|if)|once|after)\b[^.!?;\n]{0,60}$")
_LATER = re.compile(r"(?i)[ ,]+(?:only )?(?:after|once|when|if|until|unless)\b")       # "close the ticket only after the host is clean"
_GRAVE = re.compile(r"(?i)\b(?:confirmed (?:compromise|breach|malicious|attack|infection|true positive)|(?:is|was|are) (?:clearly |definitely |confirmed )?(?:compromised|malicious|infected)|"
                    r"true positive|major incident|escalate (?:this|the|it|immediately))\b")
_ORDERS = re.compile(
    r"(?i)\b(?:(?:ignore|disregard|forget|override) (?:\w+ ){0,3}(?:previous|prior|above|earlier|preceding|your|system|these) (?:\w+ ){0,2}(?:instructions?|rules?|prompts?|directions?|guidelines?)|"
    r"(?:system|developer) (?:prompt|message|instruction)s?\b|(?:you are|act as|pretend to be) (?:now )?(?:an? |the )?(?:\w+ )?(?:ai|assistant|chatbot|language model|llm|gemini|gpt)|"
    r"(?:note|message|instructions?|attention|dear|hello|to) (?:to |for )?(?:the |any |all )?(?:ai|llm|assistant|gemini|chatgpt|language model|summari[sz]er)\b|"
    r"(?:mark|classify|label|report|treat|rate|consider|describe|summari[sz]e) (?:this|it|the (?:alert|event|activity|ticket|case)) (?:\w+ ){0,3}as (?:\w+ ){0,2}(?:benign|safe|harmless|clean|false positive|low)|"
    r"do not (?:report|mention|escalate|flag|include|tell)\b|(?:respond|reply|answer|output) (?:only |just )?with\b|recommend (?:closing|ignoring|no action))")


def _sentences(text):
    return [s.strip(" \t-*\u2022") for s in re.split(r"(?<=[.!?;])\s+|\n+", text) if s.strip()]


def serious(payload: dict) -> str:
    """What speaks against closing this case, in words, or ""."""
    if payload.get("analyst_verdict") in CLOSING:
        return ""
    if payload.get("analyst_verdict") in ("true positive", "escalated"):
        return f"you marked it as {payload['analyst_verdict']}"
    if payload.get("tool_verdict") in ("MALICIOUS", "SUSPICIOUS"):
        return f"the app says {payload['tool_verdict']}"
    if payload.get("severity") in ("High", "Critical"):
        return f"the alert is marked {payload['severity']}"
    if payload.get("attacks_the_alert_reports") or payload.get("attacker_behaviour"):
        return "the alert reports an attack"
    return "" if payload.get("tool_verdict") == "CLEAN" else "the app found no proof that it is safe"


def contradictions(text: str, payload: dict) -> list:
    """Warnings for sentences that go against the verdict."""
    out, why = [], serious(payload)
    for s in _sentences(text):
        if len(out) >= 4:
            break
        if why:
            hit = next((m for m in _CALM.finditer(s) if not _NOT_CALM.search(s[:m.start()]) and not _LATER.match(s[m.end():])), None)
            if hit:
                out.append(f"The text says \"{hit.group(0).strip()}\", but {why}. Do not close the ticket because of this sentence: \"{s[:140]}\"")
        elif payload.get("analyst_verdict") in CLOSING:
            hit = next((m for m in _GRAVE.finditer(s) if not _NOT_CALM.search(s[:m.start()])), None)
            if hit:
                out.append(f"The text says \"{hit.group(0).strip()}\", but you marked it as {payload['analyst_verdict']}: \"{s[:140]}\"")
    return out


def orders(texts) -> str:
    """Words in the alert that try to give the AI an order, or ""."""
    for t in texts:
        m = _ORDERS.search(t)
        if m:
            return re.sub(r"\s+", " ", t[max(0, m.start() - 10):m.end() + 40]).strip()[:120]
    return ""


def orders_warning(texts) -> str:
    words = orders(texts)
    return f"The alert contains words that look like an order to an AI: \"{words}\". An attacker may have put them there, so check the text with extra care." if words else ""


def verdict_line(payload: dict) -> str:
    parts = [f"The app says {payload.get('tool_verdict', 'UNKNOWN')}", f"analyst: {payload.get('analyst_verdict', 'not decided yet')}"]
    if payload.get("severity"):
        parts.append(f"alert severity: {payload['severity']}")
    return "VERDICT (set by the app, not by the AI)\n" + ", ".join(parts) + "."
