
from flask import Flask, render_template, request
from PIL import Image, UnidentifiedImageError
import pytesseract
from io import BytesIO
from urllib.parse import urlparse
import re
import ipaddress

app = Flask(__name__)

# Security settings
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

ALLOWED_FORMATS = {"JPEG", "PNG"}


# ==================================
# PHISHING DETECTION ENGINE
# ==================================

def detect_phishing(email):

    import re
    import ipaddress
    from urllib.parse import urlparse
    from email.utils import getaddresses

    raw = str(email or "")
    body = raw.lower()

    findings = []
    evidence = {}
    urls_found = []

    def add(category, message, points):
        if message not in findings:
            findings.append(message)
            evidence[category] = evidence.get(category, 0) + points

    def matches(patterns):
        return any(re.search(p, body, re.I | re.S) for p in patterns)

    # 1. URGENCY AND THREATS

    urgency_patterns = [
        r"\bact immediately\b",
        r"\bimmediately\b",
        r"\burgent(?:ly)?\b",
        r"\bwithin\s+\d+\s+(?:hours?|minutes?|days?)\b",
        r"\bfinal warning\b",
        r"\blast chance\b",
        r"\baccount.{0,35}(?:suspended|locked|blocked|disabled|compromised)\b",
        r"\bpermanent(?:ly)?\s+(?:account\s+)?suspension\b",
        r"\bunless you\s+(?:act|respond|verify|pay)\b",
        r"\baction required\b",
        r"\bwill be terminated\b"
    ]

    urgency_hits = [
        p for p in urgency_patterns
        if re.search(p, body, re.I)
    ]

    if urgency_hits:
        add(
            "urgency",
            "Urgent or threatening language detected",
            min(16, 8 + 3 * (len(urgency_hits) - 1))
        )

    # 2. SAFE SECURITY DISCLAIMERS

    safe_disclosure = matches([
        r"\bnever\s+(?:share|send|provide|disclose|enter)\b.{0,60}\b(?:password|otp|pin|cvv|credentials?)\b",
        r"\bwill never ask you\b.{0,60}\b(?:password|otp|pin|cvv|credentials?)\b",
        r"\bdo not\s+(?:share|send|provide|disclose|enter)\b.{0,60}\b(?:password|otp|pin|cvv|credentials?)\b",
        r"\bwe do not ask for\b.{0,60}\b(?:password|otp|pin|cvv|credentials?)\b"
    ])

    # 3. PASSWORD AND OTP THEFT

    credential_patterns = [
        r"\b(?:enter|submit|send|share|provide|type|reply with|confirm)\b.{0,70}\b(?:password|passcode|otp|one[- ]time password|security code|pin|cvv|login credentials?)\b",
        r"\b(?:password|passcode|otp|one[- ]time password|security code|pin|cvv)\b.{0,55}\b(?:required|to verify|to unlock|to reactivate|to continue)\b",
        r"\bverify\s+(?:your\s+)?(?:password|otp|pin|cvv|security code)\b"
    ]

    if matches(credential_patterns) and not safe_disclosure:
        add(
            "credentials",
            "Request to disclose a password, OTP, PIN or security code",
            28
        )

    # 4. PERSONAL INFORMATION REQUESTS

    personal_patterns = [
        r"\b(?:enter|submit|send|share|provide|confirm|upload)\b.{0,70}\b(?:full name|date of birth|home address|billing address|phone number|mobile number|aadhaar|pan card|identity document|identity proof)\b"
    ]

    if matches(personal_patterns):
        add(
            "personal",
            "Request for personal or identity information",
            14
        )

    # 5. FINANCIAL AND PAYMENT REQUESTS

    financial_patterns = [
        r"\b(?:enter|submit|send|share|provide|update|confirm)\b.{0,65}\b(?:bank details?|card details?|credit card|debit card|cvv|account number)\b",
        r"\bpay\b.{0,45}\b(?:fee|charge|tax|customs|delivery)\b",
        r"\b(?:processing|registration|delivery|customs)\s+fee\b",
        r"\bwire transfer\b"
    ]

    if matches(financial_patterns):
        add(
            "financial",
            "Request for payment or financial information",
            17
        )

    # 6. PRIZE AND REWARD SCAMS

    prize_patterns = [
        r"\byou have won\b",
        r"\byou(?:'re| are) (?:our )?(?:lucky )?winner\b",
        r"\bclaim your (?:prize|reward|gift)\b",
        r"\bselected (?:to receive|for) (?:a )?(?:prize|reward|gift)\b",
        r"\bwon (?:a|the) lottery\b",
        r"\bfree (?:iphone|phone|gift|prize)\b"
    ]

    if matches(prize_patterns):
        add(
            "prize",
            "Unsolicited prize or reward claim",
            17
        )

    # 7. SUSPICIOUS CONTACT REQUESTS

    contact_patterns = [
        r"\bcall (?:this number|our security|our support)\b",
        r"\bbe ready to provide\b",
        r"\bcontact (?:our|the) (?:security|verification) team\b"
    ]

    if matches(contact_patterns):
        add(
            "contact",
            "Unusual phone or support verification instruction",
            10
        )

    # 8. SENDER AND EMAIL HEADER ANALYSIS

    header_lines = {}

    for key in ("from", "reply-to", "return-path"):
        match = re.search(
            rf"(?im)^\s*{re.escape(key)}\s*:\s*(.+)$",
            raw
        )

        if match:
            header_lines[key] = match.group(1).strip()

    brand_domains = {
        "amazon": ["amazon.com"],
        "google": ["google.com"],
        "microsoft": ["microsoft.com"],
        "apple": ["apple.com"],
        "paypal": ["paypal.com"],
        "netflix": ["netflix.com"],
        "facebook": ["facebook.com"],
        "instagram": ["instagram.com"]
    }

    from_addresses = getaddresses(
        [header_lines.get("from", "")]
    )

    reply_addresses = getaddresses(
        [header_lines.get("reply-to", "")]
    )

    return_addresses = getaddresses(
        [header_lines.get("return-path", "")]
    )

    def get_domain(address):
        if "@" not in address:
            return ""
        return address.rsplit("@", 1)[1].strip(" >").lower()

    for display, address in from_addresses:

        address = address.lower()
        domain = get_domain(address)

        if not domain:
            continue

        local_part = address.split("@", 1)[0]

        if "xn--" in domain:
            add(
                "sender",
                "Sender domain uses internationalized characters",
                12
            )

        for brand, official_domains in brand_domains.items():

            if brand in local_part or brand in display.lower():

                trusted = any(
                    domain == d or domain.endswith("." + d)
                    for d in official_domains
                )

                if not trusted:
                    add(
                        "sender",
                        f"Possible {brand.title()} sender impersonation: {domain}",
                        22
                    )

    if from_addresses and reply_addresses:

        from_domains = {
            get_domain(a.lower())
            for _, a in from_addresses if "@" in a
        }

        reply_domains = {
            get_domain(a.lower())
            for _, a in reply_addresses if "@" in a
        }

        if from_domains and reply_domains and from_domains.isdisjoint(reply_domains):
            add(
                "sender",
                "Reply-To domain differs from the From domain",
                16
            )

    if from_addresses and return_addresses:

        from_domains = {
            get_domain(a.lower())
            for _, a in from_addresses if "@" in a
        }

        return_domains = {
            get_domain(a.lower())
            for _, a in return_addresses if "@" in a
        }

        if from_domains and return_domains and from_domains.isdisjoint(return_domains):
            add(
                "sender",
                "Return-Path domain differs from the From domain",
                8
            )

    # 9. URL ANALYSIS

    url_pattern = r"""https?://[^\s<>"']+|www\.[^\s<>"']+"""

    extracted_urls = re.findall(
        url_pattern, raw, re.I
    )

    shorteners = {
        "bit.ly", "tinyurl.com", "t.co",
        "is.gd", "cutt.ly", "rb.gy",
        "ow.ly", "shorturl.at"
    }

    for original_url in extracted_urls:

        url = original_url.rstrip(".,!?;:)]}")

        if url.lower().startswith("www."):
            url = "http://" + url

        if url in urls_found:
            continue

        urls_found.append(url)

        try:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower().rstrip(".")

            if not host:
                add("url", "Malformed URL found in message", 10)
                continue

            if parsed.username or parsed.password:
                add(
                    "url",
                    "URL contains embedded user information",
                    18
                )

            try:
                ipaddress.ip_address(host)

                add(
                    "url",
                    "URL uses an IP address instead of a domain",
                    20
                )

            except ValueError:
                pass

            if host in shorteners:
                add(
                    "url",
                    f"URL uses a shortened link: {host}",
                    12
                )

            if "xn--" in host:
                add(
                    "url",
                    "URL uses an internationalized domain",
                    14
                )

            if parsed.scheme != "https":
                add(
                    "url",
                    "Link does not use HTTPS",
                    5
                )

            # Detect obvious brand impersonation and common substitutions.
            normalized_host = host.replace("0", "o").replace("1", "l").replace("3", "e")

            for brand, official_domains in brand_domains.items():

                official = any(
                    host == d or host.endswith("." + d)
                    for d in official_domains
                )

                if not official and brand in normalized_host:
                    add(
                        "url",
                        f"Possible {brand.title()} lookalike domain: {host}",
                        20
                    )

        except Exception:
            add(
                "url",
                "URL could not be safely analysed",
                8
            )

    # 10. CATEGORY-BASED SCORING

    category_limits = {
        "urgency": 16,
        "credentials": 28,
        "personal": 14,
        "financial": 17,
        "prize": 17,
        "contact": 10,
        "sender": 30,
        "url": 30
    }

    score = sum(
        min(evidence.get(category, 0), limit)
        for category, limit in category_limits.items()
    )

    # 11. CONTEXTUAL COMBINATION RULES

    active = set(evidence)

    # Credential theft combined with urgency.
    if "credentials" in active and "urgency" in active:
        score = max(score, 65)

    # Prize claim combined with a suspicious link or personal-data request.
    if (
        "prize" in active
        and ("personal" in active or "url" in active)
    ):
        score = max(score, 60)

    # Sender impersonation combined with credential theft.
    if "sender" in active and "credentials" in active:
        score = max(score, 65)

    # Parcel/payment scams with multiple independent indicators.
    if (
        "financial" in active
        and "personal" in active
        and "url" in active
    ):
        score = max(score, 60)

    score = min(score, 100)

    # 12. RISK CLASSIFICATION

    if score >= 60:
        risk = "High Risk"
    elif score >= 30:
        risk = "Medium Risk"
    else:
        risk = "Low Risk"

    if not findings:
        findings.append(
            "No suspicious patterns detected by current rules. "
            "This does not guarantee the email is safe."
        )

    return {
        "score": score,
        "risk": risk,
        "findings": findings,
        "urls": urls_found
    }

# ==================================
# IMAGE TEXT EXTRACTION (OCR)
# ==================================

def extract_text_from_image(uploaded_file):

    image_bytes = uploaded_file.read()

    try:
        image = Image.open(BytesIO(image_bytes))

        if image.format not in ALLOWED_FORMATS:
            raise ValueError(
                "Only JPG, JPEG and PNG images are allowed."
            )

        if image.width * image.height > 20000000:
            raise ValueError("Image dimensions are too large.")

        image.verify()

        image = Image.open(BytesIO(image_bytes))
        image = image.convert("RGB")

        extracted_text = pytesseract.image_to_string(
            image,
            lang="eng",
            timeout=15
        )

        if not extracted_text.strip():
            raise ValueError(
                "No readable text found. Try a clearer screenshot."
            )

        return extracted_text

    except UnidentifiedImageError:
        raise ValueError("Invalid image file.")

    except RuntimeError:
        raise ValueError("Image processing timed out.")


# ==================================
# HOME PAGE
# ==================================

@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    email_text = ""
    error = None
    input_type = None

    if request.method == "POST":

        email_text = request.form.get(
            "email", ""
        ).strip()

        uploaded_file = request.files.get("email_image")

        if uploaded_file and uploaded_file.filename:

            try:
                email_text = extract_text_from_image(
                    uploaded_file
                )

                input_type = "Screenshot / Image"

            except Exception as e:
                error = str(e)

        elif email_text:

            input_type = "Pasted Email"

        else:

            error = "Please paste an email or upload an image."

        if not error and email_text:

            result = detect_phishing(email_text)

            result["input_type"] = input_type
            result["extracted_text"] = email_text

    return render_template(
        "index.html",
        result=result,
        error=error,
        email_text=email_text
    )


# ==================================
# FILE SIZE ERROR
# ==================================

@app.errorhandler(413)
def file_too_large(error):

    return render_template(
        "index.html",
        result=None,
        error="Image exceeds the 5 MB upload limit.",
        email_text=""
    ), 413


# ==================================
# START FLASK SERVER
# ==================================

if __name__ == "__main__":
    app.run(debug=False)
