"""Offline language detection, no dependencies or model downloads.

Good enough to tag posts and filter the Library (the collection is English-first): the writing system
decides most languages (Cyrillic, Arabic, Hebrew, CJK...), and for Latin script the share of very common
words decides between English and the other usual suspects. Returns an ISO 639-1 code or "und".
"""
import re

_SCRIPTS = [
    ("cyrillic", 0x0400, 0x052F), ("arabic", 0x0600, 0x06FF), ("arabic", 0x0750, 0x077F), ("arabic", 0xFB50, 0xFDFF),
    ("arabic", 0xFE70, 0xFEFF), ("hebrew", 0x0590, 0x05FF), ("greek", 0x0370, 0x03FF), ("devanagari", 0x0900, 0x097F),
    ("thai", 0x0E00, 0x0E7F), ("kana", 0x3040, 0x30FF), ("cjk", 0x4E00, 0x9FFF), ("hangul", 0xAC00, 0xD7AF),
    ("georgian", 0x10A0, 0x10FF), ("armenian", 0x0530, 0x058F),
]
_SCRIPT_LANG = {"hebrew": "he", "greek": "el", "devanagari": "hi", "thai": "th", "kana": "ja", "cjk": "zh",
                "hangul": "ko", "georgian": "ka", "armenian": "hy"}

_STOPWORDS = {
    "en": "the and to of a in is that for it on with as you this are be at by not we our your have from or was "
          "will all they but has more their been its can if who about what an us them were which when out up",
    "es": "el la de que y en los del se las por un para con una su al lo como más pero sus le ya o este sí porque "
          "esta entre cuando muy sin sobre también nos hay",
    "fr": "le la les de des du et un une est en que qui dans pour pas sur au avec ce il nous vous sont par plus "
          "ne se ses aux cette mais",
    "de": "der die das und ist nicht zu den von mit sich des auf für im dem eine ein auch es an als wir sie ihr "
          "wird bei oder nach",
    "pt": "o a os as de do da dos das e que em um uma para com não por mais se na no ao foi são seu sua isso "
          "está nós",
    "it": "il lo la i gli le di del della e che un una per con non sono ma come anche si nel alla questo è",
    "id": "yang dan di ini itu dengan untuk dari tidak akan ke pada kami kita ada juga dalam atau sudah bisa "
          "mereka saya",
    "tr": "ve bir bu da de için ile çok ne ama gibi daha olarak var değil biz siz o şu en mi",
    "nl": "de het een en van ik te dat die in is niet op met zijn voor er maar om ook als bij",
}
_STOPWORDS = {k: set(v.split()) for k, v in _STOPWORDS.items()}
_WORD_RE = re.compile(r"[^\W\d_]+", re.U)
_URLISH = re.compile(r"\S+://\S+|\S+\.\w{2,}/\S*|#\S+|@\w+")


def _script_of(ch: str) -> str:
    cp = ord(ch)
    if cp < 0x0250:
        return "latin"
    for name, lo, hi in _SCRIPTS:
        if lo <= cp <= hi:
            return name
    return "other"


def detect(text: str) -> str:
    text = _URLISH.sub(" ", text or "")           # links and hashtags are not language
    letters = [c for c in text if c.isalpha()]
    if len(letters) < 15:
        return "und"
    counts = {}
    for c in letters:
        s = _script_of(c)
        counts[s] = counts.get(s, 0) + 1
    script, n = max(counts.items(), key=lambda kv: kv[1])
    if script == "cyrillic":
        return "uk" if re.search(r"[іїєґ]", text, re.I) else "ru"
    if script == "arabic":
        return "fa" if len(re.findall(r"[پچژگ]", text)) >= 2 else "ar"
    if script in _SCRIPT_LANG:
        if script == "cjk" and counts.get("kana"):
            return "ja"
        return _SCRIPT_LANG[script]
    if script != "latin":
        return "und"
    words = [w.lower() for w in _WORD_RE.findall(text)]
    if len(words) < 4:
        return "und"
    scores = {lang: sum(1 for w in words if w in sw) / len(words) for lang, sw in _STOPWORDS.items()}
    best = max(scores, key=scores.get)
    if scores[best] < 0.05:
        return "und"
    if best != "en" and scores["en"] >= scores[best] * 0.85:   # English loanwords are everywhere; ties go to en
        return "en"
    return best


LANG_NAMES = {"en": "English", "ru": "Russian", "uk": "Ukrainian", "ar": "Arabic", "fa": "Persian", "he": "Hebrew",
              "zh": "Chinese", "ja": "Japanese", "ko": "Korean", "es": "Spanish", "fr": "French", "de": "German",
              "pt": "Portuguese", "it": "Italian", "id": "Indonesian", "tr": "Turkish", "nl": "Dutch", "el": "Greek",
              "hi": "Hindi", "th": "Thai", "ka": "Georgian", "hy": "Armenian", "und": "Unknown"}
