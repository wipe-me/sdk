"""Usage: python interop.py seal|open <exchange-directory>"""

import base64
import json
import sys
from pathlib import Path

import wipeme

SITE = "https://wipe.me"
ATTACHMENT = bytes(index % 251 for index in range(600_000))


def message_from(language: str) -> str:
    return f"Hello from {language} · привет 👋"


def check(condition: bool, name: str, what: str) -> None:
    if not condition:
        raise SystemExit(f"{name}: {what} does not match")


def seal(directory: Path, kind: str, link: str, parameters: tuple[str, str], passphrase: str | None = None) -> None:
    sealed = wipeme.encrypt(
        *parameters,
        message_from("python"),
        [wipeme.AttachmentInput(ATTACHMENT, name="data.bin", type="application/octet-stream", kind="file")],
    )
    bundle = {
        "from": "python",
        "link": link,
        "passphrase": passphrase,
        "envelope": base64.b64encode(sealed.envelope).decode(),
        "deletion_key": sealed.deletion_key_header,
    }
    (directory / f"python-{kind}.json").write_text(json.dumps(bundle), encoding="utf-8")


def seal_all(directory: Path) -> None:
    # The link carries the secret in its fragment.
    message_id, secret = wipeme.generate_application_capabilities()
    seal(
        directory,
        "automatic",
        wipeme.format_application_private_link(SITE, message_id, secret),
        wipeme.envelope_crypto_parameters(wipeme.ApplicationLink(message_id, secret)),
    )

    # The passphrase is shared separately and never appears in the link.
    passphrase = "café horse battery staple"
    message_id = wipeme.generate_custom_message_id()
    seal(
        directory,
        "passphrase",
        wipeme.format_custom_private_link(SITE, message_id),
        wipeme.derive_custom_crypto_parameters(passphrase, message_id),
        passphrase,
    )


def open_all(directory: Path) -> None:
    paths = sorted(path for path in directory.glob("*.json") if not path.name.startswith("."))
    if not paths:
        raise SystemExit("nothing to open; run seal first")
    for path in paths:
        bundle = json.loads(path.read_text(encoding="utf-8"))
        link = wipeme.parse_application_private_link(bundle["link"])
        if link.custom_passphrase:
            formatted = wipeme.format_custom_private_link(SITE, link.message_id)
            parameters = wipeme.derive_custom_crypto_parameters(bundle["passphrase"], link.message_id)
        else:
            formatted = wipeme.format_application_private_link(SITE, link.message_id, link.secret)
            parameters = wipeme.envelope_crypto_parameters(link)
        check(formatted == bundle["link"], path.name, "link")

        opened = wipeme.decrypt(base64.b64decode(bundle["envelope"]), *parameters)
        check(opened.manifest["message"] == message_from(bundle["from"]), path.name, "message")
        check(opened.deletion_key_header == bundle["deletion_key"], path.name, "deletion key")
        check([item.data for item in opened.attachments] == [ATTACHMENT], path.name, "attachment")
        print(f"python opened {path.name}: {opened.manifest['message']}")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in {"seal", "open"}:
        raise SystemExit(__doc__)
    (seal_all if sys.argv[1] == "seal" else open_all)(Path(sys.argv[2]))
