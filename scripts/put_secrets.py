#!/usr/bin/env python3
"""把 secret 加密后写入 GitHub 仓库（Actions Secrets / Variables）。

GitHub 要求 secret 用仓库公钥做 sealed box 加密，明文绝不落盘。
"""
import base64
import json
import os
import subprocess
import sys

from nacl import encoding, public

API = "https://api.github.com"
REPO = os.environ["TARGET_REPO"]
TOKEN = os.environ["GH_TOKEN"]


def gh(method: str, path: str, body=None):
    cmd = [
        "curl", "-sS", "-X", method,
        f"{API}/repos/{REPO}{path}",
        "-H", f"Authorization: Bearer {TOKEN}",
        "-H", "Accept: application/vnd.github+json",
    ]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(f"curl 失败: {out.stderr}")
    text = out.stdout.strip()
    try:
        return json.loads(text) if text else {}
    except json.JSONDecodeError:
        raise SystemExit(f"非 JSON 响应: {text[:300]}")


def seal(public_key: str, value: str) -> str:
    key = public.PublicKey(public_key.encode(), encoding.Base64Encoder())
    box = public.SealedBox(key)
    return base64.b64encode(box.encrypt(value.encode())).decode()


def put_secret(public_key: str, name: str, value: str):
    payload = {"encrypted_value": seal(public_key, value), "key_id": KEY_ID}
    result = gh("PUT", f"/actions/secrets/{name}", payload)
    print(f"  secret {name}: {'OK' if not result.get('message') else result['message']}")


def main() -> int:
    global KEY_ID
    data = gh("GET", "/actions/secrets/public-key")
    if not data.get("key"):
        raise SystemExit(f"取公钥失败: {data}")
    public_key, KEY_ID = data["key"], data["key_id"]

    print(f"仓库 {REPO}")

    source_token = os.environ["SOURCE_TOKEN"]
    put_secret(public_key, "SOURCE_TOKEN", source_token)

    keystore = os.environ["KEYSTORE_PATH"]
    with open(keystore, "rb") as handle:
        b64 = base64.b64encode(handle.read()).decode()
    put_secret(public_key, "ANDROID_KEYSTORE_BASE64", b64)
    put_secret(public_key, "ANDROID_KEYSTORE_PASSWORD", os.environ["KEYSTORE_PASS"])
    put_secret(public_key, "ANDROID_KEY_ALIAS", os.environ["KEY_ALIAS"])
    put_secret(public_key, "ANDROID_KEY_PASSWORD", os.environ["KEYSTORE_PASS"])

    source_repo = os.environ["SOURCE_REPO"]
    result = gh("POST", "/actions/variables", {"name": "SOURCE_REPO", "value": source_repo})
    if result.get("message"):
        result = gh("PATCH", f"/actions/variables/SOURCE_REPO", {"name": "SOURCE_REPO", "value": source_repo})
    print(f"  variable SOURCE_REPO={source_repo}: {'OK' if not result.get('message') else result['message']}")

    names = [s["name"] for s in gh("GET", "/actions/secrets").get("secrets", [])]
    print(f"已配置 secrets: {sorted(names)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())