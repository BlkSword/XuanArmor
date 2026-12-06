#!/usr/bin/env python3
"""XuanArmor remote development helper.

Modes:
  sync   - one-shot incremental sync Windows -> Linux (default)
  watch  - continuous incremental sync (recommended for development)
  build  - sync + compile eBPF + user-space binary
  test   - sync + compile + run integration tests
  exec   - sync + run an arbitrary remote command/script

Recommended workflow (scheme 1):
  1. On Windows: python .sync_remote.py watch
  2. Edit code locally; it auto-syncs to /tmp/xuanarmor-sync on the test box.
  3. On Linux: run cargo build / tests directly, no need to git push first.
  4. Git commit/push stays on Windows.
"""

import argparse
import os
import stat
import sys
import time

import paramiko

# 远程测试机地址，通过环境变量配置，避免把真实 IP/用户名提交到仓库。
HOST = os.environ.get("XUANARMOR_REMOTE_HOST", "127.0.0.1")
USER = os.environ.get("XUANARMOR_REMOTE_USER", "root")
# 目标目录可用环境变量覆盖：部署机的工作副本在 /srv/xuanarmor/repo，
# 开发草稿默认仍用 /tmp/xuanarmor-sync。
REMOTE_DIR = os.environ.get("XUANARMOR_REMOTE_DIR", "/tmp/xuanarmor-sync")
LOCAL_DIR = os.path.dirname(os.path.abspath(__file__))


def load_password() -> str:
    """Load remote password from env, .remote_pass file, or prompt."""
    pwd = os.environ.get("XUANARMOR_REMOTE_PASS")
    if pwd:
        return pwd
    pass_file = os.path.join(LOCAL_DIR, ".remote_pass")
    if os.path.exists(pass_file):
        with open(pass_file, "r", encoding="utf-8") as f:
            return f.read().strip()
    import getpass

    # 非交互环境（CI/后台任务）没有 tty 时 getpass 会挂起或抛异常，直接返回空串，
    # 由连接阶段以公钥认证或给出明确错误。
    if not sys.stdin.isatty():
        return ""
    return getpass.getpass("Remote password: ")


def load_private_key() -> paramiko.PKey | None:
    """Try to load an SSH private key from common locations."""
    key_paths = []
    ssh_dir = os.path.expanduser("~/.ssh")
    for name in ("id_ed25519", "id_rsa", "id_ecdsa", "id_dsa"):
        key_paths.append(os.path.join(ssh_dir, name))
    if os.environ.get("XUANARMOR_REMOTE_KEY"):
        key_paths.insert(0, os.path.expanduser(os.environ["XUANARMOR_REMOTE_KEY"]))

    for path in key_paths:
        if not os.path.exists(path):
            continue
        for key_cls in (
            paramiko.Ed25519Key,
            paramiko.RSAKey,
            paramiko.ECDSAKey,
        ):
            try:
                return key_cls.from_private_key_file(path)
            except paramiko.SSHException:
                continue
            except OSError:
                break
    return None


# 密码与私钥都尝试加载：连接时显式密码优先（见 main()）。
# 旧实现只在没有私钥时才读密码，导致“有 id_ed25519 但测试机只开密码认证”直接失败。
PRIVATE_KEY = load_private_key()
PASSWORD = load_password()

# 只在远端构建需要的文件才同步：node_modules（约 3100 个文件/129MB）、
# 本地 dist 产物（14MB）、设计稿（design/，7.4MB）都会让 SFTP 同步慢到不可用。
# console/dist 也被 "dist" 覆盖；控制台产物已提交在 xuanarmor/web/app.html。
EXCLUDES = {".git", "target", ".claude", ".remote_pass", "node_modules", "dist", "design"}
# 需要同步的隐藏目录：.cargo/config.toml 提供 xtask alias，缺了会导致
# `cargo xtask ...` 在远端不可用。
HIDDEN_ALLOWED = {".cargo"}


def _hidden_ok(part: str) -> bool:
    return part in HIDDEN_ALLOWED


def should_upload(rel_path: str) -> bool:
    parts = rel_path.replace("\\", "/").split("/")
    for part in parts:
        if not part:
            continue
        if part in EXCLUDES:
            return False
        if part.startswith(".") and not _hidden_ok(part):
            return False
    return True


def scan_local(root: str):
    """Return {rel_path: (mtime, size)} for all local files."""
    result = {}
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        if rel_dir == ".":
            rel_dir = ""
        rel_dir_unix = rel_dir.replace("\\", "/")
        if not should_upload(rel_dir_unix):
            dirnames[:] = []
            continue

        dirnames[:] = [
            d
            for d in dirnames
            if (not d.startswith(".") or _hidden_ok(d)) and d not in EXCLUDES
        ]

        for f in filenames:
            if f.startswith("."):
                continue
            rel = rel_dir_unix + "/" + f if rel_dir_unix else f
            if not should_upload(rel):
                continue
            full = os.path.join(dirpath, f)
            try:
                st = os.stat(full)
            except OSError:
                continue
            result[rel] = (st.st_mtime, st.st_size)
    return result


def scan_remote(sftp, root: str):
    """Return {rel_path: (mtime, size)} for all remote files."""
    result = {}

    def walk(remote_path: str, rel_prefix: str):
        try:
            attrs = sftp.listdir_attr(remote_path)
        except IOError:
            return
        for attr in attrs:
            name = attr.filename
            if name.startswith(".") and not _hidden_ok(name):
                continue
            rel = (rel_prefix + "/" + name) if rel_prefix else name
            if not should_upload(rel):
                continue
            full_remote = remote_path + "/" + name
            if stat.S_ISDIR(attr.st_mode):
                walk(full_remote, rel)
            else:
                result[rel] = (attr.st_mtime, attr.st_size)

    walk(root, "")
    return result


def ensure_remote_dir(sftp, remote_path: str):
    """递归创建远端目录。

    SFTP 的 mkdir 不会自动创建父目录：首次同步到空机器时
    `console/src/api` 这类多级路径会因为 `console/src` 不存在直接 put 失败。
    """
    if not remote_path:
        return
    absolute = remote_path.startswith("/")
    current = ""
    for part in remote_path.strip("/").split("/"):
        if not part:
            continue
        current = f"{current}/{part}" if current else (f"/{part}" if absolute else part)
        try:
            sftp.mkdir(current)
        except IOError:
            pass


def upload_file(sftp, local_root: str, rel: str, remote_root: str):
    local_file = os.path.join(local_root, rel.replace("/", os.sep))
    remote_file = remote_root + "/" + rel
    remote_parent = remote_root + "/" + os.path.dirname(rel.replace("/", os.sep))
    if remote_parent != remote_root:
        ensure_remote_dir(sftp, remote_parent.replace("\\", "/"))
    sftp.put(local_file, remote_file)


def remove_remote(sftp, remote_root: str, rel: str):
    try:
        sftp.remove(remote_root + "/" + rel)
    except IOError:
        pass


def sync_incremental(sftp, ssh, local: str, remote: str):
    """Upload changed/new files and remove remote files no longer present locally."""
    local_files = scan_local(local)
    remote_files = scan_remote(sftp, remote)

    uploaded = 0
    removed = 0

    for rel, (lmtime, lsize) in local_files.items():
        if rel not in remote_files:
            print(f"  + {rel}")
            upload_file(sftp, local, rel, remote)
            uploaded += 1
        else:
            rmtime, rsize = remote_files[rel]
            # Upload if newer or size differs. Add small tolerance for mtime
            # rounding over SFTP.
            if lmtime > rmtime + 1 or lsize != rsize:
                print(f"  ~ {rel}")
                upload_file(sftp, local, rel, remote)
                uploaded += 1

    for rel in remote_files:
        if rel not in local_files:
            print(f"  - {rel}")
            remove_remote(sftp, remote, rel)
            removed += 1

    if uploaded == 0 and removed == 0:
        print("  (already up to date)")
    else:
        print(f"  {uploaded} uploaded, {removed} removed")


def sync_full(sftp, ssh, local: str, remote: str):
    """Nuke remote dir and re-upload everything."""
    print("Performing full sync...")
    ssh.exec_command(f"rm -rf {remote} && mkdir -p {remote}")
    time.sleep(0.5)
    ensure_remote_dir(sftp, remote)
    for rel in sorted(scan_local(local).keys()):
        upload_file(sftp, local, rel, remote)
    print("Full sync complete.")


def run_command(ssh, cmd: str) -> int:
    print(f"\n>>> {cmd}")
    stdin, stdout, stderr = ssh.exec_command(cmd)
    stdin.close()
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    if out:
        print(out, end="")
    if err:
        print(err, file=sys.stderr, end="")
    return stdout.channel.recv_exit_status()


def env_setup() -> str:
    home = "/root" if USER == "root" else f"/home/{USER}"
    return (
        f"export PATH={home}/.cargo/bin:$PATH "
        f"&& export RUSTUP_HOME={home}/.rustup "
        f"&& export CARGO_HOME={home}/.cargo"
    )


def run_build(ssh, remote_dir: str) -> int:
    env = env_setup()
    cmds = [
        f"cd {remote_dir} && {env} && cargo +nightly build --package xuanarmor-ebpf --target bpfel-unknown-none -Z build-std=core --release -q",
        f"cd {remote_dir} && {env} && cargo build --package xuanarmor --target x86_64-unknown-linux-musl --release -q",
        f"cd {remote_dir} && {env} && cargo build --package xuanarmor-hub --release -q",
    ]
    for cmd in cmds:
        code = run_command(ssh, cmd)
        if code != 0:
            return code
    return 0


def run_test(ssh, remote_dir: str) -> int:
    code = run_build(ssh, remote_dir)
    if code != 0:
        return code
    cmd = f"cd {remote_dir} && sudo SKIP_BUILD=1 bash ./tests/netns_test.sh"
    return run_command(ssh, cmd)


def run_exec(ssh, remote_dir: str, cmd: str) -> int:
    full = f"cd {remote_dir} && {cmd}"
    return run_command(ssh, full)


def watch(sftp, ssh, local: str, remote: str):
    print(f"Watching {local} -> {remote} (Ctrl+C to stop)")
    last_snapshot = {}
    while True:
        snapshot = scan_local(local)
        if snapshot != last_snapshot:
            print(f"\n[{time.strftime('%H:%M:%S')}] Changes detected, syncing...")
            sync_incremental(sftp, ssh, local, remote)
            last_snapshot = snapshot
        time.sleep(2)


def main():
    parser = argparse.ArgumentParser(
        description="XuanArmor remote sync / build / test helper"
    )
    parser.add_argument(
        "mode",
        choices=["sync", "watch", "build", "test", "exec"],
        default="sync",
        nargs="?",
        help="sync=incremental sync; watch=continuous sync; build=sync+compile; test=sync+compile+test; exec=sync+run remote command",
    )
    parser.add_argument(
        "--cmd",
        default="",
        help="Command to run in exec mode (relative to remote_dir)",
    )
    args = parser.parse_args()

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_kwargs: dict[str, object] = {
        "username": USER,
        "look_for_keys": False,
        "allow_agent": False,
    }
    # 显式密码优先：部分测试机只开 password 认证，带公钥会被服务端直接拒绝
    # （paramiko 抛 BadAuthenticationType，根本不会回退到密码）。
    if PASSWORD:
        connect_kwargs["password"] = PASSWORD
    elif PRIVATE_KEY is not None:
        connect_kwargs["pkey"] = PRIVATE_KEY
    ssh.connect(HOST, **connect_kwargs)
    sftp = ssh.open_sftp()

    exit_code = 0
    try:
        if args.mode == "sync":
            print(f"Incremental sync to {HOST}:{REMOTE_DIR}")
            sync_incremental(sftp, ssh, LOCAL_DIR, REMOTE_DIR)
        elif args.mode == "watch":
            watch(sftp, ssh, LOCAL_DIR, REMOTE_DIR)
        elif args.mode == "build":
            print(f"Incremental sync to {HOST}:{REMOTE_DIR}")
            sync_incremental(sftp, ssh, LOCAL_DIR, REMOTE_DIR)
            exit_code = run_build(ssh, REMOTE_DIR)
        elif args.mode == "test":
            print(f"Incremental sync to {HOST}:{REMOTE_DIR}")
            sync_incremental(sftp, ssh, LOCAL_DIR, REMOTE_DIR)
            exit_code = run_test(ssh, REMOTE_DIR)
        elif args.mode == "exec":
            if not args.cmd:
                print("ERROR: --cmd required for exec mode", file=sys.stderr)
                sys.exit(2)
            print(f"Incremental sync to {HOST}:{REMOTE_DIR}")
            sync_incremental(sftp, ssh, LOCAL_DIR, REMOTE_DIR)
            exit_code = run_exec(ssh, REMOTE_DIR, args.cmd)
    finally:
        sftp.close()
        ssh.close()

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
