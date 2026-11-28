#!/usr/bin/env python3
"""XuanArmor GitHub Release 发布脚本（唯一实现）。

用法：
    export GH_TOKEN=ghp_xxx          # Linux / Git Bash / macOS
    python3 scripts/publish-release.py

    # Windows PowerShell
    $env:GH_TOKEN = "ghp_xxx"
    python scripts/publish-release.py

前置条件：
    1. 本地已打 tag 并推送：git push origin <TAG>
    2. 已设置 GH_TOKEN（Classic token，需要 repo 权限）
    3. 已生成发布产物：bash scripts/build-release.sh（写入 dist/）

审阅问题 P2-19：此前有 publish-release.sh / .py / .ps1 三份实现，
默认产物目录与资产清单各不相同（.sh 用 dist/ 含 Hub，.py/.ps1 用 target/
且缺 Hub 与 SHA256SUMS）。现在只保留这一份，资产清单与 build-release.sh、
release.yml 对齐，并在上传前校验 SHA256SUMS。

可用环境变量：
    ASSET_DIR   自定义产物目录（默认 dist/）
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO = "BlkSword/XuanArmor"

# 与 scripts/build-release.sh、.github/workflows/release.yml 保持一致的产物清单。
DEFAULT_ASSETS = [
    Path("dist/xuanarmor-x86_64-unknown-linux-musl"),
    Path("dist/xuanarmor.bpf.o"),
    Path("dist/xuanarmor-hub-x86_64-unknown-linux-gnu"),
    Path("dist/SHA256SUMS"),
]


def current_version() -> str:
    """从 xuanarmor/Cargo.toml 读取当前版本。"""
    text = Path("xuanarmor/Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not m:
        print("错误：无法从 xuanarmor/Cargo.toml 读取版本号")
        sys.exit(1)
    return m.group(1)


VERSION = current_version()
TAG = f"v{VERSION}"
ASSET_DIR = Path(os.environ["ASSET_DIR"]) if os.environ.get("ASSET_DIR") else None


def load_token() -> str:
    token = os.environ.get("GH_TOKEN", "")
    if not token:
        print("错误：请先设置 GH_TOKEN 环境变量")
        print("示例：export GH_TOKEN=ghp_xxxxxxxxxxxx")
        sys.exit(1)
    return token


def ensure_tag_exists() -> None:
    """tag 未推送时 GitHub 会按目标分支新建 tag，容易发布错版本，这里提前拦截。"""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--verify", TAG],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        print("警告：未找到 git，跳过本地 tag 校验")
        return
    if result.returncode != 0:
        print(f"错误：本地不存在 tag {TAG}（请先 git tag {TAG} && git push origin {TAG}）")
        sys.exit(1)


def verify_checksums(assets: list[Path]) -> None:
    """上传前用 SHA256SUMS 校验二进制，避免把上一次构建的陈旧产物发出去。"""
    sums = next((p for p in assets if p.name == "SHA256SUMS"), None)
    if sums is None:
        print("警告：产物中没有 SHA256SUMS，跳过校验")
        return
    expected: dict[str, str] = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            expected[parts[1].lstrip("*")] = parts[0].lower()
    if not expected:
        print("警告：SHA256SUMS 为空，跳过校验")
        return
    for asset in assets:
        if asset.name == "SHA256SUMS" or asset.name not in expected:
            continue
        digest = hashlib.sha256(asset.read_bytes()).hexdigest()
        if digest != expected[asset.name]:
            print(f"错误：{asset.name} 校验和不匹配（SHA256SUMS 可能已过期，请重新构建）")
            sys.exit(1)
    print(f"==> 已校验 {len(expected)} 个产物的 SHA256")


def api_request(url: str, method: str = "GET", data: bytes | None = None, headers: dict | None = None):
    """发送 GitHub API 请求，返回 (status_code, body_bytes)。"""
    req = urllib.request.Request(url, method=method)
    if data is not None:
        req.data = data
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def check_existing_release(token: str) -> bool:
    url = f"https://api.github.com/repos/{REPO}/releases/tags/{TAG}"
    status, _ = api_request(url, headers={"Authorization": f"token {token}"})
    return status == 200


def extract_changelog_body() -> str:
    changelog = Path("CHANGELOG.md").read_text(encoding="utf-8")
    body_lines = []
    in_section = False
    for line in changelog.splitlines():
        if line.startswith(f"## {VERSION}"):
            in_section = True
            continue
        if line.startswith("## "):
            in_section = False
        if in_section:
            body_lines.append(line)
    body = "\n".join(body_lines).strip()
    return body or f"XuanArmor {TAG} release."


def create_release(token: str, body: str) -> str:
    payload = {
        "tag_name": TAG,
        "name": f"XuanArmor {TAG}",
        "body": body,
        "draft": False,
        "prerelease": False,
    }
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github.v3+json",
        "Content-Type": "application/json; charset=utf-8",
    }
    status, resp = api_request(
        f"https://api.github.com/repos/{REPO}/releases",
        method="POST",
        data=data,
        headers=headers,
    )
    if status != 201:
        print(f"创建 release 失败，HTTP {status}")
        print(resp.decode("utf-8", errors="replace"))
        sys.exit(1)
    return json.loads(resp.decode("utf-8"))["upload_url"].replace("{?name,label}", "")


def upload_asset(token: str, upload_url: str, path: Path) -> bool:
    headers = {
        "Authorization": f"token {token}",
        "Content-Type": "application/octet-stream",
    }
    status, resp = api_request(
        f"{upload_url}?name={path.name}",
        method="POST",
        data=path.read_bytes(),
        headers=headers,
    )
    if status != 201:
        print(f"  [FAIL] {path.name} (HTTP {status})")
        print(resp.decode("utf-8", errors="replace"))
        return False
    print(f"  [OK] {path.name}")
    return True


def collect_assets() -> list[Path]:
    if ASSET_DIR and ASSET_DIR.exists():
        return sorted(p for p in ASSET_DIR.iterdir() if p.is_file())
    missing = [str(p) for p in DEFAULT_ASSETS if not p.exists()]
    if missing:
        print("错误：以下产物不存在，可先执行 bash scripts/build-release.sh 或设置 ASSET_DIR")
        for path in missing:
            print(f"  - {path}")
        sys.exit(1)
    return list(DEFAULT_ASSETS)


def main() -> None:
    if not Path("CHANGELOG.md").exists():
        print("错误：请在仓库根目录执行本脚本")
        sys.exit(1)

    token = load_token()
    ensure_tag_exists()

    print(f"==> 检查 GitHub 上是否已存在 release {TAG}")
    if check_existing_release(token):
        print(f"错误：GitHub 上已存在 {TAG} release，请先删除或更换版本号")
        sys.exit(1)

    assets = collect_assets()
    verify_checksums(assets)

    print(f"==> 从 CHANGELOG.md 提取 {TAG} 发布说明")
    body = extract_changelog_body()

    print(f"==> 创建 GitHub Release {TAG}")
    upload_url = create_release(token, body)

    print("==> 上传产物")
    failed = [a for a in assets if not upload_asset(token, upload_url, a)]
    if failed:
        print(f"错误：{len(failed)} 个产物上传失败，请到 GitHub 页面手动补传：")
        for item in failed:
            print(f"  - {item}")
        sys.exit(1)

    print("")
    print(f"==> 发布完成：https://github.com/{REPO}/releases/tag/{TAG}")


if __name__ == "__main__":
    main()
