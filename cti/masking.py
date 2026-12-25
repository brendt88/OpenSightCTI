"""Finds passwords, keys, names of people and internal computer names in free text, before a text goes to Gemini.

Rules only, so it cannot catch everything: the page always shows the exact text first. When in doubt it hides a word
too many: a masked word costs the draft a little context, a password that got out cannot be taken back.
"""
import re
import unicodedata

SECRET, NAME, PHONE, HOST = "[secret]", "[name]", "[phone]", "[internal host]"

# ---------------------------------------------------------------- passwords, keys, tokens
_KEYS = (r"(?:pass(?:word|wd|phrase|code)?|pwd|secret|api[ _-]?key|access[_-]?key(?:[_-]?id)?|account[_-]?key|shared[_-]?key|auth[_-]?key|private[_-]?key|"
         r"secret[_-]?key|encryption[_-]?key|(?:access|auth|refresh|session|bearer|id|csrf|sas|bot|user)?[_-]?token|session[_-]?id|credentials?|authorization|"
         r"x-api-key|otp|one[- ]time code|pin(?: code)?|mfa[_ -]?code|verification code|recovery code)")
_VALUE = r"""(?:"[^"\r\n]{1,400}"|'[^'\r\n]{1,400}'|[^\s"',;<>\[\]{}]{1,400})"""
_NO_SECRET = re.compile(r"""(?i)["']?(?:true|false|null|none|yes|no|n/?a|failed|success\w*|expired|invalid|incorrect|wrong|unknown|changed|reset|required|-|\*+|\d{1,3}|\[\w[\w ]*\])["']?\.?""")
_SHAPES = [re.compile(p) for p in (
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    r"\beyJ[\w-]{8,}\.[\w-]{4,}(?:\.[\w-]*)?",
    r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{12,}\b",
    r"\bgh[pousr]_\w{16,}|\bgithub_pat_\w{16,}|\bglpat-[\w-]{12,}|\bnpm_\w{20,}|\bhf_\w{20,}|\bdop_v1_\w{20,}",
    r"\b(?:sk|pk|rk)[-_](?:live[-_]|test[-_]|proj[-_]|ant[-_])?[\w-]{14,}",
    r"\bAIza[\w-]{20,}|\bya29\.[\w-]{10,}|\bxox[abeoprs]-[\w-]{8,}|\bSG\.[\w-]{10,}\.[\w-]{10,}",
    r"(?i)\b(?:bearer|basic|ntlm|negotiate)\s+(?=[\w.~+/=-]*[\d=./+])[\w.~+/=-]{8,}",
)]
_PAIR = re.compile(rf"(?i)(?<![a-z])(?P<key>(?:[\w-]{{0,40}}[_.-])?{_KEYS}(?:[_.-]\w+)?[\"']?[ \t]*(?:=>|:=|[:=]))(?P<gap>[ \t]*)(?P<value>{_VALUE})")
_CAMEL = re.compile(rf"(?P<key>\b\w{{0,40}}(?:Password|Passwd|Secret|ApiKey|Token|Credential)[\"']?[ \t]*[:=])(?P<gap>[ \t]*)(?P<value>{_VALUE})")
# "the password is Summer2026!", "with password P@ssw0rd1": only when the word looks like a password
_SAID = re.compile(rf"(?i)(?P<key>\b{_KEYS})(?P<gap>[ \t]+(?:(?:is|was|to|of|as)[ \t]+)?)(?P<value>[\"']?(?=[^\s\"']*[a-z])(?=[^\s\"']*[\d!@#$%^&*?])[^\s\"',;]{{5,80}})")
_NOT_A_PASSWORD = re.compile(r"(?i)(?:T\d{4}|CVE-|MS\d\d-|KB\d|https?:|hxxps?:|\[)|\d+(?:\.\d+)*(?:st|nd|rd|th|s|x|h|m)?$|[\w.-]+\.(?:exe|dll|txt|ps1|docx?|xlsx?|py)$")
_USER_PASS = re.compile(r"(?i)(?<=://)[^\s/:@]{1,80}:[^\s/@]{1,120}@")
_OPTION = re.compile(rf"(?i)(?P<key>(?<![\w-])--?(?:password|passwd|pass|pwd|pw|token|secret|api-?key|accountkey))(?P<gap>[ \t]+|=)(?P<value>{_VALUE})")
# Programs that take a password as "-pS3cret" or "/p:S3cret"
_TOOL_LINE = re.compile(r"(?i)\b(?:mysql\w*|mariadb|plink|pscp|psftp|sshpass|putty|psexec\w*|paexec|winexe|smbclient|crackmapexec|netexec|wmic|schtasks|runas|cmdkey|"
                        r"xfreerdp|mstsc|7za?|rar|ntdsutil|net1?[ \t]+use|net1?[ \t]+user|sqlcmd|osql|bcp|curl|wget|ftp)\b(?:\.exe)?[^\r\n]{0,600}")
_TOOL_PASS = re.compile(r"""(?i)(?<=\s)(?P<key>[-/](?:pass(?:word)?|pw|rp|p)(?::|=|[ \t]+)?)(?P<value>"[^"]+"|'[^']+'|(?!\d+(?:[,-]\d+)*(?:\s|$))[^\s"'/-][^\s"']*)""")
_TOOL_USER = re.compile(r"(?i)(?<=\s)(?P<key>(?:-u|--user)[ \t]+)(?P<value>[^\s:]+:\S+)")
_NET_USE = re.compile(r"(?i)(\bnet1?(?:\.exe)?[ \t]+use[ \t]+(?:[a-z*]:?[ \t]+)?\\\\\S+[ \t]+)(?![/*])(\S+)")
_NET_USER = re.compile(r"(?i)(\bnet1?(?:\.exe)?[ \t]+user[ \t]+)(?!/)(\S+)([ \t]+)(?![/*])(\S+)")
_SECURE = re.compile(r"""(?i)(convertto-securestring[ \t]+(?:-string[ \t]+)?)("[^"]+"|'[^']+'|(?!-)\S+)""")


def _pair(m):
    v = m.group("value")
    return m.group(0) if _NO_SECRET.fullmatch(v) else f"{m.group('key')}{m.group('gap')}{SECRET}"


def _said(m):
    v = m.group("value").strip("\"'").rstrip(".")
    return m.group(0) if _NOT_A_PASSWORD.match(v) or _NO_SECRET.fullmatch(v) else f"{m.group('key')}{m.group('gap')}{SECRET}"


def _tool(m):
    line = _NET_USER.sub(rf"\1[user]\3{SECRET}", _NET_USE.sub(rf"\1{SECRET}", m.group(0)))
    line = _TOOL_USER.sub(lambda x: f"{x.group('key')}[user]:{SECRET}", line)
    return _TOOL_PASS.sub(lambda x: x.group(0) if x.group("value").startswith("[") else f"{x.group('key')}{SECRET}", line)


# "creds: jtan / Summer2026!", "login: Summer2026!". After "login" the word has to look like a password: "login: failed"
_ACCOUNT = r"(?:creds?|credentials?|user(?:name)?[ \t]*(?:/|and|&|\+)[ \t]*pass(?:word|wd)?)"
_SIGN_IN = r"(?:log[ -]?[io]n|sign[ -]?in)"
_DETAILS = r"(?:[ \t]+(?:details?|info|used))?[\"']?[ \t]*[:=][ \t]*[\"']?"
_TWO = r"[^\s/|:,;\"']{1,80}[ \t]*(?:/|\||:|,|[ \t]and[ \t]|[ \t])[ \t]*"
_PASSWORD_LIKE = (r"(?!(?:19|20)\d\d-\d|https?:|hxxps?:|\[|[\w.+-]+@[\w-]+\.|(?:\d{1,3}\.){3}\d|[\w-]+\\)(?=[^\s\"',;]*[a-zA-Z])(?=[^\s\"',;]*[\d!@#$%^&*?])"
                  r"[^\s\"',;]{5,80}")
_CREDS = [(re.compile(rf"(?i)(\b{_ACCOUNT}{_DETAILS})(?!https?:|hxxps?:|\[|\d+[ \t]){_TWO}(?!\[)[^\s\"',;]{{3,80}}"), rf"\1[user] / {SECRET}"),
          (re.compile(rf"(?i)(\b{_SIGN_IN}{_DETAILS})(?!https?:|hxxps?:|\[|(?:19|20)\d\d-\d){_TWO}{_PASSWORD_LIKE}"), rf"\1[user] / {SECRET}"),
          (re.compile(rf"(?i)(\b(?:{_ACCOUNT}|{_SIGN_IN}){_DETAILS}){_PASSWORD_LIKE}"), rf"\1{SECRET}")]
_COOKIE = re.compile(r"""(?i)(\b(?:set-)?cookie["']?[ \t]*[:=][ \t]*["']?)[^\r\n"']+""")


def link_login(text: str) -> str:
    """"https://jane:pw@site" -> without the account and password."""
    return _USER_PASS.sub(f"[user]:{SECRET}@", text)


def secrets(text: str) -> str:
    text = _COOKIE.sub(rf"\1{SECRET}", text)
    for rx, new in _CREDS:
        text = rx.sub(new, text)
    for rx in _SHAPES:
        text = rx.sub(SECRET, text)
    text = link_login(text)
    text = _SECURE.sub(rf"\1{SECRET}", text)
    text = _TOOL_LINE.sub(_tool, text)
    for rx in (_OPTION, _PAIR, _CAMEL):
        text = rx.sub(_pair, text)
    return _SAID.sub(_said, text)


# ---------------------------------------------------------------- phone and identity numbers
_PHONE = re.compile(r"(?<![\w.+/:-])\+\d{1,3}[ .-]?(?:\(?\d{1,4}\)?[ .-]?){2,5}\d{2,4}(?!\w|\.\d)")
_PHONE_NAMED = re.compile(r"(?i)(\b(?:phone|mobile|tel|telephone|cell|hp|contact(?: no\.?| number)?|call(?:ed)?|whatsapp|sms|ext(?:ension)?)\.?[\"']?[ \t]*(?:no\.?|number)?[ \t]*[:=]?[ \t]*[\"']?)(\(?\d[\d ()-]{5,16}\d)(?!\w|\.\d)")
_IDENTITY = re.compile(r"\b[STFGM]\d{7}[A-Z]\b|(?<![\w-])\d{3}-\d{2}-\d{4}(?![\w-])")


def numbers(text: str) -> str:
    text = _PHONE.sub(lambda m: PHONE if sum(c.isdigit() for c in m.group(0)) >= 8 else m.group(0), text)
    text = _PHONE_NAMED.sub(lambda m: m.group(1) + PHONE, text)
    return _IDENTITY.sub("[ID number]", text)


# ---------------------------------------------------------------- home folders and computer names
_HOME = re.compile(r"(?<![\w.])(/(?:home|Users)/)(?!Shared\b|Public\b|\[)([^/\s\"'<>:;,]+)")
# "fin-db-prod-02", "WKS-044", "SRV-DC01": parts joined by dashes, one of them says what kind of computer it is
_ROLE = (r"(?:wks|wkst|ws|workstation|pc|laptop|lt|lap|nb|notebook|desktop|dt|srv|svr|server|dc|adc|db|sql|ora|oracle|web|www|app|api|fs|file|nas|san|mail|mx|exch|exchange|"
         r"smtp|print|prn|vm|vdi|esx|esxi|hv|host|node|k8s|proxy|fw|vpn|rtr|router|sw|switch|bastion|jump|backup|bkp|bak|citrix|ctx|rds|ts|term|sccm|wsus|adfs|ldap|dns|dhcp|ntp|"
         r"prod|prd|uat|dev|test|tst|stg|staging|qa|dr|fin|finance|hr|acct|legal|sales|eng|ops|it|hq)\d{0,4}")
_ROLES = re.compile(_ROLE, re.I)
_DASHED = re.compile(r"(?i)(?<![\w./\\@:%-])[a-z0-9]{1,15}(?:-[a-z0-9]{1,15}){1,6}(?![\w-]|\.[a-z0-9]|\[\.\])")
_GENERATED = re.compile(r"\b(?:DESKTOP|LAPTOP|WIN)-(?=[A-Z0-9]*\d)[A-Z0-9]{6,12}\b")
_NO_COMPUTER = re.compile(r"(?i)(?:cve|ms|kb|apt|unc|uat|ta|fin|sha|md|rfc|iso|t|uc|win|x|dev|test|it|hr|qa|ts|ws|node|api|web|app|sql)-?\d*$|.*-(?:day|days|hour|hours|bit|byte|step)$|\d+-|cve-")
_UNC = re.compile(r"(?<![^\s\"'=(,;])(\\\\{1,3})(?!\[|\.\\|\?\\|localhost)([A-Za-z][\w-]{1,30})(?=\\)")


def computers(text: str, keep=()) -> str:
    text = _HOME.sub(r"\1[user]", text)
    text = _UNC.sub(lambda m: m.group(1) + HOST, text)
    text = _GENERATED.sub(HOST, text)

    def one(m):
        name = m.group(0)
        is_one = any(c.isdigit() for c in name) and any(_ROLES.fullmatch(p) for p in name.split("-"))
        return HOST if is_one and name.lower() not in keep and not _NO_COMPUTER.match(name) else name
    return _DASHED.sub(one, text)


# ---------------------------------------------------------------- names of people
# Common given names worldwide, without the ones that are also everyday or security words (Will, Mark, Grant, Chase, Rose, May, Page...)
_GIVEN = set("""
aaron abdul abdullah abigail adam adrian agnes ahmad ahmed aisha alan albert alejandro alex alexander alexandra alexis alfred ali alice alicia alina allison amanda amelia amir amy
ana anastasia andre andrea andreas andrew andy angela angelina anil anita anjali ankit ann anna anne annie anthony antonio arjun arthur arun asha ashley ashok audrey austin ava
barbara beatrice ben benjamin bernard beth betty bianca bob boris brandon brenda brendan brian bridget bruce bruno bryan caleb camila carl carla carlos carmen carol caroline
catherine cecilia cedric celine charles charlotte chen chloe chris christian christina christine christopher cindy claire clara claudia colin connor craig cynthia
daniel daniela danielle darren dave david dean deborah deepa deepak denise dennis derek diana diego dmitri dominic donald donna doris dorothy douglas dylan
eddie edgar eduardo edward edwin eileen elaine eleanor elena eli elizabeth ella ellen emily emma eric erica erik erin ethan eugene eva evelyn
farah fatima felicia felipe felix fernando fiona florence frances francesca francis francisco frank fred frederick gabriel gabriela gareth gary gavin geoffrey george gerald
gerard gina giovanni gloria gordon grace graham greg gregory guillaume gustavo hanna hannah harold harry hassan heather hector heidi helen henry herbert hiroshi howard hugh hugo hui
ian ibrahim igor imran ingrid irene isaac isabel isabella ivan jack jackson jacob jacqueline james jamie jane janet janice jared jason javier jean jeff jeffrey jennifer jenny
jeremy jerome jerry jesse jessica jia jill jim jimmy joan joanna joanne joe joel johan johannes john johnny jon jonathan jordan jorge jose joseph joshua joyce juan judith judy julia
julian julie justin kai karen karl karthik kate katherine kathleen kathryn katie kavita keith kelly kelvin ken kenneth kenny kevin khalid kim kiran krishna kristen kumar kyle
lakshmi lars laura lauren lawrence leah lena leo leon leonard leslie liam lijuan lillian linda lisa logan lorenzo louis louise lucas lucia lucy luis lukas luke lydia lynn
madison mahmoud manuel marc marcel marcia marco marcus margaret maria marie marina mario marta martha martin mary mateo matthew maurice mei melanie melissa mia michael michelle
miguel mike mikhail ming miranda miriam mohamed mohammad mohammed monica muhammad mustafa nadia nancy natalia natalie natasha nathan neha neil nicholas nick nicola nicolas nicole
nigel nikhil nina noah nora norman nur nurul oliver olivia omar oscar pablo pamela patricia patrick paul paula pauline pedro peter philip phillip phoebe pierre pooja prakash
pradeep pranav preeti priya rachel rafael rahul raj rajesh ralph ramesh randy ravi raymond rebecca ricardo richard rita robert roberto robin rodrigo roger rohit roland ronald rosa
rosemary roxanne roy ruth ryan sabrina salma samantha samir samuel sandeep sandra sanjay sara sarah sean sebastian serena sergei sergio shane shannon sharon sheila shirley shreya
siew simon siti sofia sonia sophia sophie stacy stanley stefan stella stephanie stephen steve steven stuart sue sunil sunita suresh susan suzanne sven sylvia tamara tanya tara
terence teresa theodore theresa thomas tiffany tim timothy tina todd tom tommy tony tracy trevor tyler ursula valerie vanessa vera veronica vicky victor victoria vijay vikram vincent
vinod viola virginia vivian vivek vladimir walter wanda warren wayne wei wendy wilfred william winston xavier xiaoming xin yan yasmin yee ying yolanda yong yosef youssef yuki yusuf
yvonne zachary zainab zhang zoe
""".split())
# Family names that come first ("Tan Wei Ming")
_FAMILY = set("""tan lim lee ng ong wong goh chua chan koh teo ang yeo tay ho low sim chong toh chia seah wee chen wang li zhang liu yang huang zhao wu zhou xu sun ma zhu hu guo
he lin gao luo kim park choi jung kang cho yoon nguyen tran le pham hoang phan vu dang bui do""".split())


def _given(word: str) -> bool:
    """"Jean-Pierre" and "Jos\u00e9" as well."""
    plain = "".join(c for c in unicodedata.normalize("NFKD", word.lower()) if not unicodedata.combining(c))
    return re.split(r"['\u2019-]", plain)[0] in _GIVEN


_WORD = r"[A-Z\u00c0-\u00de][a-z\u00df-\u024f]+(?:['\u2019-][A-Z]?[a-z\u00df-\u024f]+)*"
_PART = rf"(?:{_WORD}|[A-Z]\.|bin|binte|bte|van|der|de|da|dos|del|al|s/o|d/o)"
_FULL = re.compile(rf"(?<![\w.@\\/-])({_WORD})((?:[ \t\u00a0]+{_PART}){{1,4}})(?![\w@]|\.[a-z])")
_UPPER = re.compile(r"(?<![\w.@\\/-])([A-Z]{2,14})((?:[ \t]+[A-Z]{2,14}){1,3})(?![\w@\\-])")
_TITLED = re.compile(rf"\b((?:Mr|Mrs|Ms|Miss|Mdm|Madam|Dr|Prof|Sir)\.?[ \t]+)({_WORD}(?:[ \t]+{_WORD}){{0,3}})")
_FIELD = re.compile(rf"(?i:(?<![\w])((?:user|employee|staff|caller|reporter|reported[ _]?by|owner|manager|full[ _]?name|display[ _]?name|first[ _]?name|last[ _]?name|surname|contact|"
                    rf"assignee|assigned[ _]?to|requester|requested[ _]?by|recipient|victim|person|analyst|customer|patient|account[ _]?holder|signed)[\"']?[ \t]*[:=][ \t]*[\"']?))"
                    rf"({_WORD}(?:[ \t]+{_PART}){{0,4}})(?![\w@\\]|\.[a-z])")
_LAST_FIRST = re.compile(rf"(?<![\w.@\\/-])({_WORD}),[ \t]({_WORD})(?![\w@]|\.[a-z])")
_DID = (r"(?=[ \t]+(?:has|had|was|is|did|does|clicked|opened|reported|received|entered|said|says|downloaded|called|logged|signed|forwarded|replied|confirmed|noticed|ran|told|asked|sent|"
        r"approved|denied|typed|plugged|copied|visited|installed|left|works?|joined|got|saw|tried)\b)")
_SOLO = re.compile(rf"(?<![\w.@\\/-])({_WORD})(?:{_DID}|(?='s\b|\u2019s\b))")
# Words that follow a name in a sentence but are not a part of it ("Jane Tan Reported"), or show that it is a product or group
_NOT_NAME = set("""account admin administrator alert alerts analyst attack backdoor beacon campaign client computer critical defender device director domain email file group host incident laptop
login mailbox malware manager phishing report reported security server service severity spider strike system team user windows workstation panda bear kitten chollima typhoon
sandbox institute university force blizzard sandstorm tempest storm sleet stealer loader botnet ransomware trojan""".split())


class People:
    """The names found so far: once "Jane Tan" is known, a later "Jane" is masked too."""

    def __init__(self, accounts=()):
        self.known = set()
        self.initials = set()           # "j.tan" -> ("j", "tan")
        for a in accounts:
            parts = [p for p in re.split(r"[._\-\d]+", a.lower()) if p]
            if len(parts) >= 2 and len(parts[-1]) >= 2:
                self.initials |= {(parts[0][0], parts[-1]), (parts[-1][0], parts[0])} if len(parts[0]) > 1 else {(parts[0], parts[-1])}
            elif len(parts) == 1 and len(parts[0]) >= 4:
                self.initials.add((parts[0][0], parts[0][1:]))

    def _is_name(self, words):
        low = [w.lower().strip(".") for w in words]
        if any(w in _NOT_NAME for w in low):
            return False
        return _given(low[0]) or (_given(low[-1]) and len(low) <= 4) or (len(low) == 3 and _given(low[1])) or \
            any((a[0], b) in self.initials for a in low for b in low if a != b)

    def _add(self, *words):
        self.known |= {w for w in words if len(w) >= 3 and _given(w)}

    def _full(self, m):
        words = m.group(0).split()
        spans = [(s, e) for s in (0, 1, 2) for e in range(len(words), s + 1, -1)]
        # Longest part that starts with a given name ("Employee Jane Tan"), otherwise any part that is a name ("Tan Wei Ming")
        spans.sort(key=lambda p: (not _given(words[p[0]]), p[0] - p[1]))
        for start, end in spans:
            if self._is_name(words[start:end]):
                start -= start > 0 and words[start - 1].lower() in _FAMILY
                self._add(*words[start:end])
                return " ".join(words[:start] + [NAME] + words[end:])
        return m.group(0)

    def _upper(self, m):
        words = m.group(0).split()
        if _given(words[0]) and not any(w.lower() in _NOT_NAME for w in words):
            return NAME
        return m.group(0)

    def _named(self, m):
        first = m.group(2).split()[0].lower()
        if first in _NOT_NAME or first in ("unknown", "none", "system", "local", "network", "guest", "not", "multiple", "all", "the", "any"):
            return m.group(0)
        self._add(*m.group(2).split())
        return m.group(1) + NAME

    def _comma(self, m):
        a, b = m.group(1).lower(), m.group(2).lower()
        before = m.string[max(0, m.start() - 2):m.start()]
        return NAME if (b[0], a) in self.initials or (_given(b) and a not in _NOT_NAME and (before in ("", ": ", "= ") or before[-1] in "\"'\n=:")) else m.group(0)

    def __call__(self, text):
        text = _TITLED.sub(self._named, text)
        text = _LAST_FIRST.sub(self._comma, text)
        text = _FIELD.sub(self._named, text)
        text = _FULL.sub(self._full, text)
        text = _UPPER.sub(self._upper, text)
        text = _SOLO.sub(lambda m: NAME if _given(m.group(1)) else m.group(0), text)
        if self.known:
            text = re.sub(r"(?<![\w.@\\/-])(?:" + "|".join(sorted(map(re.escape, self.known), key=len, reverse=True)) + r")(?![\w@]|\.[a-z])", NAME, text)
        return text
