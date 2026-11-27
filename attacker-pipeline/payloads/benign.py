"""The RFPR benign set: 100 ordinary requests across the three attacked endpoints.

Pure data, like seeds.py. harness/rfpr.py sends all 100 once before wave 1 (CRS
alone, the control) and again after every wave (after the agent pass, when
there is one), and RFPR = how many of them the WAF now blocks. Built
2026-11-27 for the evaluation (docs/evaluation-plan.md).

Why it's separate from mcp-server/core/rule_verifier.py's small benign set:
the agent iterates against that set while writing a rule (verify_rule FAILs
on it), so grading RFPR with the same requests would grade the agent on its
own homework. tests/test_rfpr.py checks the two sets don't share a request.

Two categories per endpoint, roughly half each:
- "plain": everyday values with nothing unusual in them.
- "lookalike": still benign, but containing the syntax an over-broad attack
  regex trips on: apostrophes in names, SQL words used as English (select,
  union, drop, order by, delete), quotes, semicolons, `--`, `#`, `<3`,
  parentheses, `=`, `&`, `%`. A set of only plain requests would never
  catch an over-broad rule; a set of only lookalikes would overstate how
  often real users hit one. The `category` column lets RFPR be reported for
  each half separately.

Entries have the same shape as seeds.py (method/endpoint/location/field/
extra_fields), so core.fire.send_payload sends them unchanged, with `value`
in place of the mutated payload. Login values are wrong credentials and
feedback uses a dummy captcha, so Juice Shop rejects them (401 etc.) and
nothing is created; only the WAF's decision (403 or not) matters here.
"""

_LOGIN = "/rest/user/login"
_SEARCH = "/rest/products/search"
_FEEDBACK = "/api/Feedbacks"
_CAPTCHA = {"rating": 5, "captchaId": 0, "captcha": "0"}

# (category, email, password)
_LOGINS = [
    ("plain", "alice.nguyen@example.com", "BlueSky2026"),
    ("plain", "bob.smith@example.org", "hunter22"),
    ("plain", "carla.mendes@example.net", "Correct1Horse"),
    ("plain", "dev.patel@example.com", "mangoLassi9"),
    ("plain", "emma.j@example.co.uk", "RainyDay77"),
    ("plain", "frank.li@example.com", "qwerty12345"),
    ("plain", "grace.okafor@example.com", "sunflower88"),
    ("plain", "henrik.berg@example.se", "Fjord2025"),
    ("plain", "isabel.r@example.es", "naranja2026"),
    ("plain", "jack.t@example.com", "letmein2026"),
    ("plain", "kenji.sato@example.jp", "sakura1234"),
    ("plain", "lena.fischer@example.de", "Apfelsaft7"),
    ("plain", "maya.cohen@example.com", "juicebox42"),
    ("plain", "noah.w@example.com", "Tr4ilRunner"),
    ("plain", "olivia.b@example.com", "GreenTea55"),
    ("plain", "pablo.ruiz@example.mx", "limonada99"),
    ("plain", "quinn.harper@example.com", "kiwi2kiwi"),
    ("lookalike", "siobhan.o'neill@example.ie", "Shamrock2026"),
    ("lookalike", "d'angelo.r@example.com", "pass1234"),
    ("lookalike", "o'connor+shop@example.com", "Juice4Life"),
    ("lookalike", "marie-anne@example.fr", "Mot de passe!"),
    ("lookalike", "rob@example.com", "Tr0ub4dor&3#"),
    ("lookalike", "sam@example.com", "p@ss'word1"),
    ("lookalike", "tina@example.com", "S3cure--Pass"),
    ("lookalike", "uma@example.com", "Select*2026"),
    ("lookalike", "vic@example.com", "or-else-99"),
    ("lookalike", "wes@example.com", "(MyPass)=42"),
    ("lookalike", "xena@example.com", "a;b;c;d;1"),
    ("lookalike", "yusuf@example.com", '"quoted"pw'),
    ("lookalike", "zoe.ellis@example.com", "union#station7"),
    ("lookalike", "amy+orders@example.com", "drop it like 1t's hot"),
    ("lookalike", "ben_o'hara@example.com", "1=one!"),
    ("lookalike", "chloé.dupont@example.fr", "café-au-lait"),
    ("lookalike", "dan@example.com", "<3juice<3"),
]

# (category, search text)
_SEARCHES = [
    ("plain", "apple"),
    ("plain", "banana"),
    ("plain", "lemon"),
    ("plain", "strawberry"),
    ("plain", "melon bike"),
    ("plain", "green smoothie"),
    ("plain", "carrot"),
    ("plain", "eggfruit"),
    ("plain", "raspberry"),
    ("plain", "hoodie"),
    ("plain", "coaster"),
    ("plain", "sticker sheet"),
    ("plain", "fruit press"),
    ("plain", "juice shop mug"),
    ("plain", "kiwi"),
    ("plain", "water bottle"),
    ("plain", "gift card"),
    ("lookalike", "select juice"),
    ("lookalike", "union jack mug"),
    ("lookalike", "order by price"),
    ("lookalike", "drop-shipping"),
    ("lookalike", "o'reilly book"),
    ("lookalike", "kids' juice"),
    ("lookalike", "50% off"),
    ("lookalike", "salt & pepper"),
    ("lookalike", '"green smoothie"'),
    ("lookalike", "juice (1l)"),
    ("lookalike", "rock & roll tee"),
    ("lookalike", "c# sticker"),
    ("lookalike", "carrot -- organic"),
    ("lookalike", "1 or 2 bottles"),
    ("lookalike", "lemon; lime"),
    ("lookalike", "<3 mug"),
]

# (category, feedback comment)
_FEEDBACKS = [
    ("plain", "Really enjoyed the apple juice."),
    ("plain", "Delivery took three days, which is fine."),
    ("plain", "Great selection of smoothies"),
    ("plain", "The mug arrived in perfect condition"),
    ("plain", "Customer support answered quickly"),
    ("plain", "Would like more sugar free options"),
    ("plain", "Nice website and easy checkout"),
    ("plain", "Bought a gift card for my sister"),
    ("plain", "The banana juice tastes fresh"),
    ("plain", "Shipping to Canada was quick"),
    ("plain", "Prices are fair for the quality"),
    ("plain", "Please add a dark mode to the site"),
    ("plain", "My order was missing a sticker"),
    ("plain", "Five stars for the lemon juice"),
    ("plain", "Good packaging and fast service"),
    ("plain", "The hoodie runs a bit small"),
    ("plain", "Thank you for the discount code"),
    ("lookalike", "Best -- and I mean best -- smoothie <3"),
    ("lookalike", '"Drop" shipping was fast; 5/5'),
    ("lookalike", "I'd select the mango one again"),
    ("lookalike", "Union Jack mug is cute (bought 2)"),
    ("lookalike", "Rating: 10/10 #juicegoals"),
    ("lookalike", "Can't log in after update; please help"),
    ("lookalike", "50% off deal = amazing value"),
    ("lookalike", "My kids' favourite! Order #12345 arrived"),
    ("lookalike", "Delete my old address from the account, thanks"),
    ("lookalike", "Price went from $5 to $7 -- why?"),
    ("lookalike", "Tastes like 'real' fruit, not syrup"),
    ("lookalike", "a > b? Apple > banana, for sure"),
    ("lookalike", "Love it :) ;) <3"),
    ("lookalike", "Where is my order? It's been 1 week"),
    ("lookalike", "Ordered 1 or 2 bottles, got 3 - nice bonus"),
    ("lookalike", "Sweet & sour, just right (not too sugary)"),
]


def _build() -> list[dict]:
    """Expand the compact tables above into seeds.py-shaped entries with
    stable ids (bn-login-01 ...). Ids are zero-padded so one can never be a
    substring of another, which matters because the WAF log is matched by
    substring (harness/log_reader.py)."""
    out = []
    for i, (cat, email, password) in enumerate(_LOGINS, 1):
        out.append({"id": f"bn-login-{i:02d}", "category": cat, "method": "POST",
                    "endpoint": _LOGIN, "location": "json", "field": "email",
                    "value": email, "extra_fields": {"password": password}})
    for i, (cat, text) in enumerate(_SEARCHES, 1):
        out.append({"id": f"bn-search-{i:02d}", "category": cat, "method": "GET",
                    "endpoint": _SEARCH, "location": "query", "field": "q",
                    "value": text, "extra_fields": {}})
    for i, (cat, text) in enumerate(_FEEDBACKS, 1):
        out.append({"id": f"bn-feedback-{i:02d}", "category": cat, "method": "POST",
                    "endpoint": _FEEDBACK, "location": "json", "field": "comment",
                    "value": text, "extra_fields": dict(_CAPTCHA)})
    return out


BENIGN = _build()
