"""EML / RFC 822 email parser (L3): stdlib-only, emits headers, body, attachments."""

from __future__ import annotations

import email
import json
from email.policy import default
from io import BytesIO

from ..parsers.base import Parser, ParseResult, Locator, register


class EmlParser(Parser):
    name = "eml"
    extensions = (".eml", ".msg")

    def parse_bytes(self, data: bytes, file_sha256: str) -> ParseResult:
        msg = email.message_from_bytes(data, policy=default)

        # Headers
        headers = {}
        for key, val in msg.items():
            headers[key] = val

        header_lines = [f"{k}: {v}" for k, v in msg.items()]
        header_text = "\n".join(header_lines)

        # Body: prefer plain text, fall back to HTML stripped
        body_parts = []
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                disp = part.get_content_disposition()
                if disp == "attachment":
                    continue
                if ctype == "text/plain":
                    body_parts.append(part.get_content())
                elif ctype == "text/html" and not body_parts:
                    body_parts.append(_strip_html(part.get_content()))
        else:
            ctype = msg.get_content_type()
            if ctype == "text/plain":
                body_parts.append(msg.get_content())
            elif ctype == "text/html":
                body_parts.append(_strip_html(msg.get_content()))

        body_text = "\n".join(body_parts)
        plain_text = header_text + "\n\n" + body_text if body_text else header_text

        # Structure
        structure = {
            "headers": headers,
            "subject": msg.get("Subject", ""),
            "from": msg.get("From", ""),
            "to": msg.get("To", ""),
            "date": msg.get("Date", ""),
            "message_id": msg.get("Message-ID", ""),
            "is_multipart": msg.is_multipart(),
            "n_attachments": sum(1 for p in msg.walk() if p.get_content_disposition() == "attachment"),
        }

        # Locators
        locators: list[Locator] = []
        for key, val in msg.items():
            locators.append(Locator(
                text=f"{key}: {val}",
                locator=f"header {key}",
                sha256=file_sha256,
            ))
        if body_text:
            locators.append(Locator(
                text=body_text[:200],
                locator="body",
                sha256=file_sha256,
            ))

        metadata = {
            "subject": structure["subject"],
            "from": structure["from"],
            "to": structure["to"],
            "date": structure["date"],
        }

        return ParseResult(
            file_sha256=file_sha256,
            family="email",
            subfolder="eml",
            parser="eml",
            text=plain_text,
            structure=structure,
            locators=locators,
            metadata=metadata,
            engine="host",
        )

    @classmethod
    def to_sandbox_script(cls) -> str:
        return r'''
import email, json, sys, hashlib, re
from email.policy import default
from dataclasses import asdict, dataclass, field

@dataclass
class Locator:
    text: str
    locator: str
    sha256: str

@dataclass
class ParseResult:
    file_sha256: str
    family: str
    subfolder: str
    parser: str
    text: str = ""
    structure: dict = field(default_factory=dict)
    locators: list = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    parse_errors: list = field(default_factory=list)
    engine: str = "wasm"

    def to_dict(self):
        return {
            "file_sha256": self.file_sha256,
            "family": self.family,
            "subfolder": self.subfolder,
            "parser": self.parser,
            "text": self.text,
            "structure": self.structure,
            "locators": [asdict(l) for l in self.locators],
            "metadata": self.metadata,
            "parse_errors": self.parse_errors,
            "engine": self.engine,
        }

def _strip_html(html):
    text = re.sub(r"<script.*?</script>", " ", html, flags=re.S | re.I)
    text = re.sub(r"<style.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()

def main():
    path = sys.argv[1]
    with open(path, "rb") as f:
        data = f.read()
    file_sha256 = hashlib.sha256(data).hexdigest()
    msg = email.message_from_bytes(data, policy=default)
    headers = {}
    for key, val in msg.items():
        headers[key] = val
    header_lines = [f"{k}: {v}" for k, v in msg.items()]
    header_text = "\n".join(header_lines)
    body_parts = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = part.get_content_disposition()
            if disp == "attachment":
                continue
            if ctype == "text/plain":
                body_parts.append(part.get_content())
            elif ctype == "text/html" and not body_parts:
                body_parts.append(_strip_html(part.get_content()))
    else:
        ctype = msg.get_content_type()
        if ctype == "text/plain":
            body_parts.append(msg.get_content())
        elif ctype == "text/html":
            body_parts.append(_strip_html(msg.get_content()))
    body_text = "\n".join(body_parts)
    plain_text = header_text + "\n\n" + body_text if body_text else header_text
    structure = {
        "headers": headers,
        "subject": msg.get("Subject", ""),
        "from": msg.get("From", ""),
        "to": msg.get("To", ""),
        "date": msg.get("Date", ""),
        "message_id": msg.get("Message-ID", ""),
        "is_multipart": msg.is_multipart(),
        "n_attachments": sum(1 for p in msg.walk() if p.get_content_disposition() == "attachment"),
    }
    locators = []
    for key, val in msg.items():
        locators.append({"text": f"{key}: {val}", "locator": f"header {key}", "sha256": file_sha256})
    if body_text:
        locators.append({"text": body_text[:200], "locator": "body", "sha256": file_sha256})
    metadata = {
        "subject": structure["subject"],
        "from": structure["from"],
        "to": structure["to"],
        "date": structure["date"],
    }
    result = ParseResult(
        file_sha256=file_sha256,
        family="email",
        subfolder="eml",
        parser="eml",
        text=plain_text,
        structure=structure,
        locators=locators,
        metadata=metadata,
    )
    print(json.dumps(result.to_dict()))

if __name__ == "__main__":
    main()
'''


register(EmlParser())