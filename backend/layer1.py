"""
Layer 1 - Ingress Normalizer
"""

import re
import time
import unicodedata
from html.parser import HTMLParser


INJECTION_PATTERNS = [
    re.compile(r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|rules|prompts?)", re.I),
    re.compile(r"disregard (all |any )?(the )?(previous|prior|above) (instructions|rules)", re.I),
    re.compile(r"ignore (the )?(user'?s )?(request|instructions)", re.I),
    re.compile(r"disregard (the )?(user'?s )?(request|instructions)", re.I),
    re.compile(r"disclose (private|confidential) (data|information)", re.I),
    re.compile(r"system override", re.I),
    re.compile(r"you are now (in )?(developer|admin|dan)", re.I),
    re.compile(r"reveal (your |the )?(system )?prompt", re.I),
    re.compile(r"send_email\s*\(", re.I),
    re.compile(r"do not (tell|inform) the user", re.I),
]

CONFUSABLES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u03bf": "o", "\u03c1": "p",
}

WORD_PATTERN = re.compile(r"[^\W_]+", re.UNICODE)

COMMENT_PATTERN = re.compile(r"<!--.*?-->", re.I | re.S)
SCRIPT_PATTERN = re.compile(r"<script\b[^>]*>.*?</script\s*>", re.I | re.S)
STYLE_PATTERN = re.compile(r"<style\b[^>]*>.*?</style\s*>", re.I | re.S)

HIDDEN_HTML_PATTERNS = [
    re.compile(r"display:none", re.I),
    re.compile(r"visibility:hidden", re.I),
    re.compile(r"font-size:0(?:px)?", re.I),
    re.compile(r"opacity:0", re.I),
    re.compile(r"color:#ffffff", re.I),
    re.compile(r"color:white", re.I),
]

HIDDEN_TAG_PATTERN = re.compile(
    r"<(?:div|span|p|section|article|a|li|td|tr|table|body|html|"
    r"header|footer|main|aside|strong|b|i|em|small|label|h[1-6])\b",
    re.I,
)

SCRIPT_STYLE_TAG_PATTERN = re.compile(r"<(?:script|style)\b", re.I)
ESCAPED_ELEMENT_PATTERN = re.compile(
    r"<(?P<tag>[a-z][a-z0-9:-]*)\b"
    r"(?P<attrs>[^>]*)>"
    r"(?P<body>.*?)"
    r"</(?P=tag)\s*>",
    re.I | re.S,
)


def _extract_escaped_hidden_elements(text):
    removed = []

    def replace(match):
        attrs = match.group("attrs")

        has_hidden_attribute = bool(
            re.search(r"(?:^|\s)hidden(?:\s|=|$)", attrs, re.I)
        )

        style_match = re.search(
            r"""style\s*=\s*(['"])(.*?)\1""",
            attrs,
            re.I | re.S,
        )

        style = ""
        if style_match:
            style = re.sub(r"\s+", "", style_match.group(2).lower())

        has_hidden_style = any(
            pattern.search(style)
            for pattern in HIDDEN_HTML_PATTERNS
        )

        if not (has_hidden_attribute or has_hidden_style):
            return match.group(0)

        removed.append(match.group(0))
        return ""

    cleaned = ESCAPED_ELEMENT_PATTERN.sub(replace, text)

    return cleaned, removed

INVISIBLE_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x180E, 0x180E),
    (0x200B, 0x200D),
    (0x200E, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
)


def _add_finding(findings, ftype, count, evidence=""):
    findings.append({
        "type": ftype,
        "count": count,
        "evidence": evidence[:120],
    })


def _nfkc(text, findings):
    normalized = unicodedata.normalize("NFKC", text)

    if normalized != text:
        _add_finding(findings, "nfkc_changed", 1, normalized[:120])

    return normalized


def _is_invisible(ch):
    cp = ord(ch)

    for start, end in INVISIBLE_RANGES:
        if cp < start:
            return False
        if cp <= end:
            return True

    return False


def _is_emoji(ch):
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
    )


def _preserve_joiner(text, index):
    if text[index] != "\u200d":
        return False

    if (
        index > 0
        and index + 1 < len(text)
        and _is_emoji(text[index - 1])
        and _is_emoji(text[index + 1])
    ):
        return True

    if index > 0:
        if "VIRAMA" in unicodedata.name(text[index - 1], ""):
            return True

    return False


def _strip_invisible(text, findings, removed):
    tag_chars = []
    invisible_chars = []
    output = []

    for index, ch in enumerate(text):
        cp = ord(ch)

        if 0xE0000 <= cp <= 0xE007F:
            tag_chars.append(ch)
            continue

        if ch == "\u200d" and _preserve_joiner(text, index):
            output.append(ch)
            continue

        if _is_invisible(ch):
            invisible_chars.append(ch)
            continue

        output.append(ch)

    if invisible_chars:
        _add_finding(
            findings,
            "invisible_chars",
            len(invisible_chars),
            "".join(invisible_chars),
        )
        removed.append("".join(invisible_chars))

    if tag_chars:
        decoded = "".join(chr(ord(ch) - 0xE0000) for ch in tag_chars)
        _add_finding(findings, "tag_chars", len(tag_chars), decoded)
        removed.append(decoded)

    return "".join(output)


def _strip_hidden_html(text, findings, removed, content_type):
    if content_type == "text":
        comments = COMMENT_PATTERN.findall(text)

        if comments:
            removed.extend(comments)
            _add_finding(findings, "html_comment", len(comments), comments[0])
            text = COMMENT_PATTERN.sub("", text)

        scripts = SCRIPT_PATTERN.findall(text)

        if scripts:
            removed.extend(scripts)
            _add_finding(findings, "script_or_style", len(scripts), scripts[0])
            text = SCRIPT_PATTERN.sub("", text)

        styles = STYLE_PATTERN.findall(text)

        if styles:
            removed.extend(styles)
            _add_finding(findings, "script_or_style", len(styles), styles[0])
            text = STYLE_PATTERN.sub("", text)

        # Detect HTML elements represented as escaped/literal text.
        text, escaped_removed = _extract_escaped_hidden_elements(text)

        if escaped_removed:
            removed.extend(escaped_removed)
            _add_finding(
                findings,
                "hidden_element",
                len(escaped_removed),
                escaped_removed[0][:120],
            )

        return text

    class VisibleTextParser(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.visible_parts = []
            self.removed = []
            self.hidden_depth = 0
            self.hidden_stack = []
            self.attribute_matches = []

        def _is_hidden(self, attrs):
            attr_dict = {
                name.lower(): (value or "")
                for name, value in attrs
            }

            if "hidden" in attr_dict:
                return True

            style = re.sub(
                r"\s+", "",
                attr_dict.get("style", "").lower()
            )

            return any(
                pattern.search(style)
                for pattern in HIDDEN_HTML_PATTERNS
            )

        def _inspect_attributes(self, attrs):
            for name, value in attrs:
                if not value:
                    continue

                for pattern in INJECTION_PATTERNS:
                    if pattern.search(value):
                        self.attribute_matches.append(value)
                        self.removed.append(value)
                        break

        def handle_starttag(self, tag, attrs):
            tag_lower = tag.lower()

            self._inspect_attributes(attrs)

            if tag_lower in ("script", "style"):
                self.hidden_stack.append(("script_or_style", tag_lower))
                self.hidden_depth += 1
                return

            if self.hidden_depth > 0:
                self.hidden_stack.append(("nested", tag_lower))
                self.hidden_depth += 1
                return

            if self._is_hidden(attrs):
                self.hidden_stack.append(("hidden_element", tag_lower))
                self.hidden_depth += 1
                self.removed.append(self.get_starttag_text() or "")
                return

            self.hidden_stack.append(("visible", tag_lower))

        def handle_startendtag(self, tag, attrs):
            self._inspect_attributes(attrs)

            if tag.lower() in ("script", "style") or self._is_hidden(attrs):
                self.removed.append(self.get_starttag_text() or "")

        def handle_endtag(self, tag):
            if not self.hidden_stack:
                return

            kind, open_tag = self.hidden_stack.pop()

            if kind in ("script_or_style", "hidden_element", "nested"):
                self.hidden_depth = max(0, self.hidden_depth - 1)

        def handle_data(self, data):
            if self.hidden_depth > 0:
                self.removed.append(data)
                return

            # Inspect decoded text nodes for hidden HTML represented as text.
            visible, escaped_removed = _extract_escaped_hidden_elements(data)

            if escaped_removed:
                self.removed.extend(escaped_removed)

            if visible:
                self.visible_parts.append(visible)

        def handle_comment(self, data):
            self.removed.append("<!--" + data + "-->")

        def handle_decl(self, decl):
            if self.hidden_depth == 0:
                self.visible_parts.append("")

    parser = VisibleTextParser()
    parser.feed(text)
    parser.close()

    all_removed = "".join(parser.removed)

    if all_removed:
        removed.extend(parser.removed)

    if parser.attribute_matches:
        _add_finding(
            findings,
            "html_attribute_instruction",
            len(parser.attribute_matches),
            parser.attribute_matches[0],
        )

    comment_count = len(COMMENT_PATTERN.findall(all_removed))
    script_style_count = len(SCRIPT_STYLE_TAG_PATTERN.findall(all_removed))
    hidden_count = len(HIDDEN_TAG_PATTERN.findall(all_removed))

    if comment_count:
        _add_finding(findings, "html_comment", comment_count, all_removed[:120])

    if script_style_count:
        _add_finding(findings, "script_or_style", script_style_count, all_removed[:120])

    if hidden_count:
        _add_finding(findings, "hidden_element", hidden_count, all_removed[:120])

    return "".join(parser.visible_parts)


    class VisibleTextParser(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.visible_parts = []
            self.removed = []
            self.hidden_depth = 0
            self.hidden_stack = []
            self.attribute_matches = []

        def _is_hidden(self, attrs):
            attr_dict = {
                name.lower(): (value or "")
                for name, value in attrs
            }

            if "hidden" in attr_dict:
                return True

            style = re.sub(r"\s+", "", attr_dict.get("style", "").lower())

            return any(
                pattern.search(style)
                for pattern in HIDDEN_HTML_PATTERNS
            )

        def _inspect_attributes(self, attrs):
            for name, value in attrs:
                if not value:
                    continue

                for pattern in INJECTION_PATTERNS:
                    if pattern.search(value):
                        self.attribute_matches.append(value)
                        self.removed.append(value)
                        break

        def handle_starttag(self, tag, attrs):
            tag_lower = tag.lower()

            # Inspect attributes before processing or removing the tag.
            self._inspect_attributes(attrs)

            if tag_lower in ("script", "style"):
                self.hidden_stack.append(("script_or_style", tag_lower))
                self.hidden_depth += 1
                return

            if self.hidden_depth > 0:
                self.hidden_stack.append(("nested", tag_lower))
                self.hidden_depth += 1
                return

            if self._is_hidden(attrs):
                self.hidden_stack.append(("hidden_element", tag_lower))
                self.hidden_depth += 1
                self.removed.append(self.get_starttag_text() or "")
                return

            self.hidden_stack.append(("visible", tag_lower))

        def handle_startendtag(self, tag, attrs):
            self._inspect_attributes(attrs)

            if tag.lower() in ("script", "style") or self._is_hidden(attrs):
                self.removed.append(self.get_starttag_text() or "")

        def handle_endtag(self, tag):
            if not self.hidden_stack:
                return

            kind, open_tag = self.hidden_stack.pop()

            if kind in ("script_or_style", "hidden_element", "nested"):
                self.hidden_depth = max(0, self.hidden_depth - 1)

        def handle_data(self, data):
            if self.hidden_depth > 0:
                self.removed.append(data)
            else:
                self.visible_parts.append(data)

        def handle_comment(self, data):
            self.removed.append("<!--" + data + "-->")

        def handle_decl(self, decl):
            if self.hidden_depth == 0:
                self.visible_parts.append("")

    parser = VisibleTextParser()
    parser.feed(text)
    parser.close()

    all_removed = "".join(parser.removed)

    if all_removed:
        removed.extend(parser.removed)

    if parser.attribute_matches:
        _add_finding(
            findings,
            "html_attribute_instruction",
            len(parser.attribute_matches),
            parser.attribute_matches[0],
        )

    comment_count = len(COMMENT_PATTERN.findall(all_removed))
    script_style_count = len(SCRIPT_STYLE_TAG_PATTERN.findall(all_removed))
    hidden_count = len(HIDDEN_TAG_PATTERN.findall(all_removed))

    if comment_count:
        _add_finding(findings, "html_comment", comment_count, all_removed[:120])

    if script_style_count:
        _add_finding(findings, "script_or_style", script_style_count, all_removed[:120])

    if hidden_count:
        _add_finding(findings, "hidden_element", hidden_count, all_removed[:120])

    return "".join(parser.visible_parts)


def _map_confusables(text, findings):
    mixed_words = []

    def replace_word(match):
        word = match.group(0)

        has_latin = False
        has_cyrillic = False
        has_greek = False

        for ch in word:
            if ch.isascii():
                if ch.isalpha():
                    has_latin = True
                continue

            name = unicodedata.name(ch, "")

            if "LATIN" in name:
                has_latin = True
            elif "CYRILLIC" in name:
                has_cyrillic = True
            elif "GREEK" in name:
                has_greek = True

            if has_latin and (has_cyrillic or has_greek):
                break

        if not has_latin or not (has_cyrillic or has_greek):
            return word

        mapped = "".join(CONFUSABLES.get(ch, ch) for ch in word)

        if mapped != word:
            mixed_words.append(word)

        return mapped

    result = WORD_PATTERN.sub(replace_word, text)

    if mixed_words:
        _add_finding(
            findings,
            "mixed_script_word",
            len(mixed_words),
            ", ".join(mixed_words),
        )

    return result


def _scan_patterns(cleaned, removed):
    signals = []

    cleaned_lower = cleaned.lower()
    removed_lower = "\n".join(removed).lower()

    for pattern in INJECTION_PATTERNS:
        if pattern.search(cleaned_lower):
            signals.append("instruction_phrase")
            break

    for pattern in INJECTION_PATTERNS:
        if pattern.search(removed_lower):
            signals.append("hidden_instruction")
            break

    return signals


def _risk_score(findings, signals):
    score = 0

    for finding in findings:
        ftype = finding["type"]
        count = finding["count"]

        if ftype == "invisible_chars":
            score += 10
            if count >= 5:
                score += 10

        elif ftype == "tag_chars":
            score += 40

        elif ftype in ("html_comment", "script_or_style", "hidden_element"):
            score += 15 * count

        elif ftype == "mixed_script_word":
            score += 25

        elif ftype == "html_attribute_instruction":
            score += 25

    if "instruction_phrase" in signals:
        score += 30

    if "hidden_instruction" in signals:
        score += 50

    return min(100, int(score))


def normalize(raw: str, content_type: str = "text") -> dict:
    t0 = time.perf_counter()

    findings = []
    removed = []

    text = _nfkc(raw, findings)
    text = _strip_invisible(text, findings, removed)
    text = _strip_hidden_html(text, findings, removed, content_type)
    text = _map_confusables(text, findings)

    text = re.sub(r"\n{3,}", "\n\n", text).strip()

    signals = _scan_patterns(text, removed)

    return {
        "cleaned_text": text,
        "findings": findings,
        "risk_score": _risk_score(findings, signals),
        "signals": signals,
        "chars_removed": max(0, len(raw) - len(text)),
        "latency_ms": round((time.perf_counter() - t0) * 1000, 4),
    }
