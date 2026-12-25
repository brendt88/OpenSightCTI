"""Look-alike domains and brand impersonation (shared by the Email analyser and Alert Triage).

A look-alike borrows a brand's name or spelling without being one of its domains: updates-msft-cdn.net,
login-msoffice365-verify.com, paypa1.com. The same check runs against the analyst's own organisation domains
(acme.com -> acme-payroll.com, acrne.com).
"""
import re
import unicodedata

import idna

from .extract import registrable_domain


def _reg(domain: str) -> str:
    return registrable_domain(domain) if domain else ""


# Brands most often impersonated, with the domains they really send from. Free mailboxes are never "official".
BRANDS = {
    "Microsoft": ({"microsoft", "msft", "office365", "o365", "outlook", "onedrive", "sharepoint", "azure", "m365"},
                  {"microsoft.com", "office.com", "office365.com", "microsoftonline.com", "sharepoint.com", "onmicrosoft.com",
                   "azure.com", "microsoft365.com", "skype.com", "onedrive.com", "msft.net"}),
    "Google": ({"google", "gmail", "gdrive", "googledocs"}, {"google.com", "youtube.com"}),
    "Apple": ({"apple", "icloud", "itunes"}, {"apple.com"}),
    "Amazon": ({"amazon", "aws"}, {"amazon.com", "amazon.co.uk", "amazonaws.com", "amazonses.com", "aws.com"}),
    "PayPal": ({"paypal"}, {"paypal.com", "paypal.co.uk"}),
    "DHL": ({"dhl"}, {"dhl.com", "dhl.de"}),
    "FedEx": ({"fedex"}, {"fedex.com"}),
    "UPS": ({"ups"}, {"ups.com"}),
    "DocuSign": ({"docusign"}, {"docusign.com", "docusign.net"}),
    "Adobe": ({"adobe"}, {"adobe.com", "adobesign.com"}),
    "Dropbox": ({"dropbox"}, {"dropbox.com", "dropboxmail.com"}),
    "LinkedIn": ({"linkedin"}, {"linkedin.com"}),
    "Netflix": ({"netflix"}, {"netflix.com"}),
    "Meta": ({"facebook", "meta", "instagram", "whatsapp"}, {"facebook.com", "facebookmail.com", "meta.com", "instagram.com", "whatsapp.com"}),
    "Zoom": ({"zoom"}, {"zoom.us", "zoom.com"}),
    "Okta": ({"okta"}, {"okta.com", "okta-emea.com"}),
}
# Brand words too common to judge a domain by (still count when they appear in a display name)
GENERIC_WORDS = {"meta", "zoom", "ups", "outlook"}
FREE_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
             "aol.com", "protonmail.com", "proton.me", "pm.me", "icloud.com", "me.com", "gmx.com", "gmx.net", "gmx.de",
             "mail.com", "yandex.com", "yandex.ru", "zoho.com", "tutanota.com", "tuta.io", "mail.ru", "qq.com", "163.com"}


# Characters that read alike at a glance: rn/m, vv/w, cl/d, 0/o, 1/l
_HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"))


def skeleton(text: str) -> str:
    s = text.lower()
    for a, b in _HOMOGLYPHS:
        s = s.replace(a, b)
    return s


# Letters of other alphabets that look the same as a Latin one
_CONFUSABLE = str.maketrans("\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0458\u0455\u04bb\u0501\u051b\u051d\u04cf\u043a\u043c\u0442\u043d\u0432\u0437\u0433\u0457\u0451\u0261"
                            "\u03b1\u03bf\u03c1\u03b5\u03b9\u03bd\u03ba\u03c4\u03c5\u03c7\u03b7\u03c9\u0131\u0142",
                            "aeopcxyijshdqwlkmthbzrieg" "aopeivktuxnwil")
_ENGLISH = re.compile(r"[a-z0-9.-]+")


def shown(domain: str) -> str:
    """"xn--..." with the letters that a person sees."""
    try:
        return idna.decode(domain) if "xn--" in domain else domain
    except (idna.IDNAError, UnicodeError):
        return domain


def _other_alphabet(domain):
    """(brand, why) for a name such as "p\u0430ypal.com", written with a Cyrillic "a"."""
    seen = shown(domain)
    if seen.isascii():
        return None
    plain = "".join(c for c in unicodedata.normalize("NFKD", seen.translate(_CONFUSABLE)) if not unicodedata.combining(c))
    why = f"is written '{seen}': letters of another alphabet that read as '{plain}'"
    if not _ENGLISH.fullmatch(plain):
        return None
    reg = _reg(plain)
    for brand, (_, official) in BRANDS.items():
        if reg in official:
            return brand, why
    like = lookalike(plain)
    if like:
        return like[0], why
    mixed = any(re.search(r"[a-z]", label) and re.search(r"[\u0370-\u052f]", label) for label in seen.split("."))
    if mixed:
        return plain, why
    from .noise import domain_context       # not above: noise needs extract, which is still loading then
    return (reg, why) if domain_context(reg)["popular"] and re.search(r"[\u0370-\u052f]", seen) else None


def _own_lookalike(domain, own_domains):
    """(org, why) when a domain imitates one of the analyst's own domains."""
    reg = _reg(domain)
    stem = reg.split(".")[0]
    labels = [l for l in domain.lower().replace("-", ".").split(".") if l]
    for own in own_domains or ():
        own_reg = _reg(own.strip().lower())
        if not own_reg or "." not in own_reg or reg == own_reg:
            continue
        own_stem = own_reg.split(".")[0]
        if len(own_stem) < 4:
            continue
        if stem == own_stem:
            return own_reg, f"same name as your domain {own_reg} on a different ending (.{reg.split('.', 1)[1]})"
        if skeleton(stem) == skeleton(own_stem):
            return own_reg, f"'{stem}' uses look-alike characters to read as your domain {own_reg}"
        if _lev(stem, own_stem) <= (1 if len(own_stem) < 7 else 2):
            return own_reg, f"'{stem}' is spelled almost like your domain {own_reg}"
        if own_stem in labels or stem.startswith(own_stem) or stem.endswith(own_stem):
            return own_reg, f"uses your organisation's name ({own_stem}) but is not {own_reg}"
    return None


def _lev(a: str, b: str) -> int:
    """Edit distance (small strings only): catches paypa1 / rnicrosoft style look-alikes."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def brand_claims(text: str):
    """Brands named in a display name / subject."""
    low = text.lower()
    return [b for b, (words, _) in BRANDS.items() if any(re.search(rf"(?<![a-z]){re.escape(w)}(?![a-z])", low) for w in words)]


def lookalike(domain: str, own_domains=()):
    """(brand, why) if a domain borrows a brand's name or spelling without being one of its domains."""
    reg = _reg(domain)
    if not reg or reg in FREE_MAIL:
        return None
    if "xn--" in domain:
        own = _own_lookalike("".join(c for c in shown(domain).translate(_CONFUSABLE)), own_domains) or \
            next(((o, f"is written '{shown(domain)}', with letters of another alphabet, to read as your domain {o}")
                  for o in own_domains or () if _reg(shown(domain).translate(_CONFUSABLE)) == _reg(o.strip().lower())), None)
        return own or _other_alphabet(domain)
    own = _own_lookalike(domain, own_domains)
    if own:
        return own
    for brand, (words, official) in BRANDS.items():
        if reg in official:
            return None
    labels = re.split(r"[.\-]", domain.lower())
    stem = reg.split(".")[0]
    for brand, (words, official) in BRANDS.items():
        hit = next((w for w in words if w not in GENERIC_WORDS and ((len(w) >= 3 and w in labels) or (len(w) >= 5 and w in stem))), None)
        if hit:
            return brand, f"contains '{hit}' but is not a {brand} domain"
        sk_labels, sk_stem = re.split(r"[.\-]", skeleton(domain)), skeleton(stem)
        hit = next((w for w in words if w not in GENERIC_WORDS and ((len(w) >= 3 and w in sk_labels) or (len(w) >= 5 and w in sk_stem))), None)
        if hit:
            return brand, f"reads as '{hit}' using look-alike characters, but is not a {brand} domain"
        for o in official:
            o_stem = o.split(".")[0]
            if len(o_stem) >= 5 and stem != o_stem and skeleton(stem) == skeleton(o_stem):
                return brand, f"'{stem}' uses look-alike characters to read as '{o_stem}' ({brand})"
            if len(o_stem) >= 5 and stem != o_stem and _lev(stem, o_stem) == 1:
                return brand, f"'{stem}' is one character away from '{o_stem}' ({brand})"
    return None
