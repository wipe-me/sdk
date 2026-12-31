"""Canonical Wipe.me Base58BTC capabilities and application links."""

import hashlib
import secrets
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit, urlunsplit

BASE58BTC_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
MESSAGE_ID_LENGTH = 12
SECRET_LENGTH = 16
CUSTOM_MESSAGE_ID_LENGTH = 8
AUTOMATIC_MESSAGE_ID_LENGTH = 9
AUTOMATIC_SECRET_LENGTH = 12


@dataclass(frozen=True)
class ApplicationLink:
    message_id: str
    secret: str = ""
    custom_passphrase: bool = False
    legacy: bool = False


def normalize_base58(value: str, expected_length: int) -> str:
    canonical = value.replace("-", "").replace(" ", "")
    if len(canonical) != expected_length:
        raise ValueError(f"expected {expected_length} Base58 characters, got {len(canonical)}")
    invalid = next((character for character in canonical if character not in BASE58BTC_ALPHABET), None)
    if invalid is not None:
        raise ValueError(f"invalid Base58 character {invalid!r}")
    return canonical


def group_base58(value: str, size: int = 4) -> str:
    if size < 1:
        raise ValueError("group size must be positive")
    return "-".join(value[index:index + size] for index in range(0, len(value), size))


def parse_private_link(value: str) -> tuple[str, str]:
    parsed = urlsplit(value)
    segment = parsed.path.rstrip("/").rsplit("/", 1)[-1]
    # Browsers percent-encode the spaces that protocol v1 allows as separators.
    return (
        normalize_base58(unquote(segment), MESSAGE_ID_LENGTH),
        normalize_base58(unquote(parsed.fragment), SECRET_LENGTH),
    )


def format_private_link(site: str, message_id: str, secret: str) -> str:
    parsed = urlsplit(site)
    path = f"{parsed.path.rstrip('/')}/{group_base58(normalize_base58(message_id, MESSAGE_ID_LENGTH))}"
    fragment = group_base58(normalize_base58(secret, SECRET_LENGTH))
    return urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, fragment))


def parse_application_private_link(value: str) -> ApplicationLink:
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username or parsed.password or parsed.query:
        raise ValueError("invalid private link")
    segment = parsed.path.rstrip("/").rsplit("/", 1)[-1]
    raw = segment.replace("-", "").replace(" ", "")
    if len(raw) == CUSTOM_MESSAGE_ID_LENGTH:
        if not _valid_groups(segment, 4, 2) or parsed.fragment:
            raise ValueError("invalid private link")
        return ApplicationLink(normalize_base58(raw, CUSTOM_MESSAGE_ID_LENGTH), custom_passphrase=True)
    if len(raw) == AUTOMATIC_MESSAGE_ID_LENGTH:
        if not _valid_groups(segment, 3, 3) or not _valid_groups(parsed.fragment, 3, 4):
            raise ValueError("invalid private link")
        return ApplicationLink(normalize_base58(raw, AUTOMATIC_MESSAGE_ID_LENGTH),
                               normalize_base58(parsed.fragment, AUTOMATIC_SECRET_LENGTH))
    if not _valid_groups(segment, 4, 3) or not _valid_groups(parsed.fragment, 4, 4):
        raise ValueError("invalid private link")
    message_id, secret = parse_private_link(value)
    return ApplicationLink(message_id, secret, legacy=True)


def envelope_crypto_parameters(link: ApplicationLink) -> tuple[str, str]:
    if link.custom_passphrase:
        raise ValueError("custom passphrase is required")
    if link.legacy:
        return normalize_base58(link.message_id, MESSAGE_ID_LENGTH), normalize_base58(link.secret, SECRET_LENGTH)
    return ("111" + normalize_base58(link.message_id, AUTOMATIC_MESSAGE_ID_LENGTH),
            "1111" + normalize_base58(link.secret, AUTOMATIC_SECRET_LENGTH))


def generate_application_capabilities() -> tuple[str, str]:
    return _random_base58(AUTOMATIC_MESSAGE_ID_LENGTH), _random_base58(AUTOMATIC_SECRET_LENGTH)


def format_application_private_link(site: str, message_id: str, secret: str) -> str:
    parsed = urlsplit(site)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("invalid site URL")
    path = f"{parsed.path.rstrip('/')}/{group_base58(normalize_base58(message_id, AUTOMATIC_MESSAGE_ID_LENGTH), 3)}"
    fragment = group_base58(normalize_base58(secret, AUTOMATIC_SECRET_LENGTH), 3)
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", fragment))


def format_custom_private_link(site: str, message_id: str) -> str:
    parsed = urlsplit(site)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("invalid site URL")
    path = f"{parsed.path.rstrip('/')}/{group_base58(normalize_base58(message_id, CUSTOM_MESSAGE_ID_LENGTH), 4)}"
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def derive_custom_crypto_parameters(passphrase: str, public_message_id: str) -> tuple[str, str]:
    message_id = normalize_base58(public_message_id, CUSTOM_MESSAGE_ID_LENGTH)
    if not isinstance(passphrase, str):
        raise TypeError("passphrase must be a string")
    normalized = unicodedata.normalize("NFC", passphrase)
    if not 8 <= len(normalized) <= 256:
        raise ValueError("passphrase must contain 8 through 256 characters")
    digest = hashlib.sha256(f"wipe.me/custom-passphrase/v1\0{message_id}\0{normalized}".encode()).digest()
    encoded = _encode_base58(digest).rjust(SECRET_LENGTH, "1")
    return "1111" + message_id, encoded[-SECRET_LENGTH:]


def _valid_groups(value: str, size: int, count: int) -> bool:
    parts = value.split("-")
    return len(parts) == count and all(len(part) == size for part in parts)


def _random_base58(length: int) -> str:
    return "".join(secrets.choice(BASE58BTC_ALPHABET) for _ in range(length))


def _encode_base58(value: bytes) -> str:
    number = int.from_bytes(value, "big")
    output = ""
    while number:
        number, remainder = divmod(number, 58)
        output = BASE58BTC_ALPHABET[remainder] + output
    leading = len(value) - len(value.lstrip(b"\0"))
    return "1" * leading + output
