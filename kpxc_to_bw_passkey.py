import base64
import binascii
import json
import re
import sys
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.parse import quote

PASSKEY_ATTRS = (
    "KPEX_PASSKEY",
    "KPXC_PASSKEY",
)
CREDENTIAL_ID_KEYS = ("KPEX_PASSKEY_CREDENTIAL_ID", "KPEX_PASSKEY_GENERATED_USER_ID")
PRIVATE_KEY_KEYS = ("KPEX_PASSKEY_PRIVATE_KEY_PEM", "KPEX_PASSKEY_PRIVATE_KEY")
RELYING_PARTY_KEY = "KPEX_PASSKEY_RELYING_PARTY"
USER_HANDLE_KEY = "KPEX_PASSKEY_USER_HANDLE"
USERNAME_KEYS = ("KPEX_PASSKEY_USERNAME", "KPXC_PASSKEY_USERNAME")
GUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64url_decode(text):
    text = text.strip()
    text += "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text.encode("ascii"))


def credential_id_to_bitwarden(value):
    value = value.strip()
    if not value:
        return None
    if GUID_RE.match(value):
        raw = uuid.UUID(value).bytes
    elif re.fullmatch(r"[0-9a-fA-F]{32}", value):
        raw = binascii.unhexlify(value)
    else:
        try:
            raw = b64url_decode(value)
        except (binascii.Error, ValueError):
            return None
    if len(raw) == 16:
        return str(uuid.UUID(bytes=raw))
    return "b64." + b64url(raw)


def pem_body_to_raw(value):
    lines = [ln.strip() for ln in value.strip().splitlines()]
    body = "".join(ln for ln in lines if ln and not ln.startswith("-----"))
    body += "=" * (-len(body) % 4)
    return base64.b64decode(body.encode("ascii"))


def raw_to_key_value(value):
    stripped = value.strip()
    if stripped.startswith("-----BEGIN"):
        raw = pem_body_to_raw(value)
    elif re.fullmatch(r"[A-Za-z0-9+/=\s]+", stripped):
        raw = pem_body_to_raw(value)
    else:
        raw = value.encode("utf-8")
    return b64url(raw)


def iso_utc(dt):
    if dt is None:
        dt = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def parse_kpxc_time(text):
    text = (text or "").strip()
    if not text:
        return None
    text = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt


def direct_children(node, tag):
    return [child for child in node if child.tag == tag]


def entry_strings(entry):
    result = []
    for node in direct_children(entry, "String"):
        key_el = direct_children(node, "Key")
        value_el = direct_children(node, "Value")
        key = key_el[0].text if key_el and key_el[0].text is not None else ""
        value = value_el[0].text if value_el and value_el[0].text is not None else ""
        protected = False
        if value_el:
            flag = value_el[0].get("ProtectInMemory") or value_el[0].get("Protected")
            protected = str(flag).lower() == "true"
        result.append((key, value, protected))
    return result


def build_totp(otp_value, name, username):
    value = otp_value.strip()
    if value.startswith("otpauth://"):
        return value
    if value.startswith("key="):
        params = value
    else:
        params = "secret=" + value
    return "otpauth://totp/{}:{}?{}".format(quote(name, safe=""), quote(username, safe=""), params)


def collect_passkey(attrs, name, username, creation_dt):
    lowered = {k: v for k, v, _ in attrs}
    rp_id = ""
    for key, value, _ in attrs:
        if key == RELYING_PARTY_KEY and value.strip():
            rp_id = value.strip()
    private_key = ""
    for key in PRIVATE_KEY_KEYS:
        for akey, value, _ in attrs:
            if akey == key and value.strip():
                private_key = value
                break
        if private_key:
            break
    if not rp_id or not private_key:
        return None
    key_value = raw_to_key_value(private_key)
    credential_id = None
    for key in CREDENTIAL_ID_KEYS:
        for akey, value, _ in attrs:
            if akey == key and value.strip():
                credential_id = credential_id_to_bitwarden(value)
                if credential_id:
                    break
        if credential_id:
            break
    user_handle = ""
    for key, value, _ in attrs:
        if key == USER_HANDLE_KEY and value.strip():
            user_handle = value.strip()
    pk_username = ""
    for key in USERNAME_KEYS:
        for akey, value, _ in attrs:
            if akey == key and value.strip():
                pk_username = value.strip()
                break
        if pk_username:
            break
    if not pk_username:
        pk_username = username or ""
    credential = {
        "keyType": "public-key",
        "keyAlgorithm": "ECDSA",
        "keyCurve": "P-256",
        "keyValue": key_value,
        "rpId": rp_id,
        "counter": "0",
        "rpName": rp_id,
        "discoverable": "true",
        "creationDate": iso_utc(creation_dt),
    }
    if credential_id:
        credential["credentialId"] = credential_id
    if user_handle:
        credential["userHandle"] = user_handle
    if pk_username:
        credential["userName"] = pk_username
        credential["userDisplayName"] = pk_username
    return credential


def build_item(entry, folder_id):
    attrs = entry_strings(entry)
    values = {}
    protected = {}
    for key, value, prot in attrs:
        values.setdefault(key, value)
        if prot:
            protected[key] = True
    title = (values.get("Title") or "").strip()
    username = values.get("UserName") or ""
    notes = (values.get("Notes") or "").rstrip("\n")
    creation_dt = None
    modification_dt = None
    times = direct_children(entry, "Times")
    if times:
        for node in times:
            for child in direct_children(node, "CreationTime"):
                creation_dt = parse_kpxc_time(child.text)
            for child in direct_children(node, "LastModificationTime"):
                modification_dt = parse_kpxc_time(child.text)
    uris = []
    for key, value, _ in attrs:
        if key == "URL" and value.strip():
            uris.append({"uri": value.strip(), "match": None})
    extra_urls = []
    for key, value, _ in attrs:
        match = re.fullmatch(r"KP2A_URL_(\d+)", key)
        if match and value.strip():
            extra_urls.append((int(match.group(1)), value.strip()))
    for _, url in sorted(extra_urls):
        uris.append({"uri": url, "match": None})
    totp = None
    for key, value, _ in attrs:
        if key == "otp" and value.strip():
            totp = build_totp(value, title, username)
            break
    fields = []
    for key, value, prot in attrs:
        key = key.strip()
        if not key or not value.strip():
            continue
        if key in ("Title", "UserName", "Password", "URL", "Notes", "otp"):
            continue
        if key == RELYING_PARTY_KEY or any(key.startswith(p) for p in PASSKEY_ATTRS):
            continue
        if re.fullmatch(r"KP2A_URL_\d+", key):
            continue
        fields.append({"name": key, "value": value, "type": 1 if prot else 0})
    login = {
        "uris": uris,
        "username": username if username.strip() else None,
        "password": values.get("Password") if (values.get("Password") or "").strip() else None,
        "totp": totp,
    }
    passkey = collect_passkey(attrs, title, username, creation_dt)
    if passkey:
        login["fido2Credentials"] = [passkey]
    item = {
        "id": str(uuid.uuid4()),
        "organizationId": None,
        "folderId": folder_id,
        "type": 1,
        "reprompt": 0,
        "name": title,
        "notes": notes if notes else None,
        "favorite": False,
        "fields": fields,
        "login": login,
        "collectionIds": None,
        "passwordHistory": [],
        "revisionDate": iso_utc(modification_dt or creation_dt),
        "creationDate": iso_utc(creation_dt),
        "deletedDate": None,
    }
    return item, bool(passkey)


def convert(xml_path):
    tree = ET.parse(xml_path)
    root = tree.getroot()
    if root.tag != "KeePassFile":
        root_node = root.find("Root")
        if root_node is None:
            raise SystemExit("Not a KeePassXC/KeePass2 XML export: missing KeePassFile/Root")
    else:
        root_node = root.find("Root")
        if root_node is None:
            raise SystemExit("Missing KeePassFile > Root node")
    root_group = None
    for group in root_node:
        if group.tag == "Group":
            root_group = group
            break
    if root_group is None:
        raise SystemExit("Missing KeePassFile > Root > Group node")
    folders = []
    items = []
    folder_map = {}

    def ensure_folder(path):
        if path in folder_map:
            return folder_map[path]
        folder = {"id": str(uuid.uuid4()), "name": path}
        folders.append(folder)
        folder_map[path] = folder["id"]
        return folder["id"]

    passkey_count = 0

    def walk(group, prefix):
        nonlocal passkey_count
        folder_id = None
        if prefix:
            folder_id = ensure_folder(prefix)
        for entry in direct_children(group, "Entry"):
            item, has_passkey = build_item(entry, folder_id)
            items.append(item)
            if has_passkey:
                passkey_count += 1
        for child in direct_children(group, "Group"):
            name_el = direct_children(child, "Name")
            name = name_el[0].text if name_el and name_el[0].text else "-"
            child_prefix = f"{prefix}/{name}" if prefix else name
            walk(child, child_prefix)

    walk(root_group, "")
    return {"folders": folders, "items": items}, passkey_count


def main():
    if len(sys.argv) < 2:
        print("usage: kpxc_to_bw_passkey.py <keepassxc_export.xml> [output.json]")
        return 1
    xml_path = sys.argv[1]
    if len(sys.argv) > 2:
        out_path = sys.argv[2]
    else:
        out_path = xml_path.rsplit(".", 1)[0] + "_bitwarden.json"
    result, passkeys = convert(xml_path)
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2)
    print(f"entries={len(result['items'])} folders={len(result['folders'])} passkeys={passkeys} -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())