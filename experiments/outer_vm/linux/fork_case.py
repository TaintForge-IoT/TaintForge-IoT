"""Fixed inputs and expected identities of the outer-VM file-repair check."""
import base64
import hashlib

CONFIG_PATH = "/etc/device.conf"
CONFIG = b"blue"
INPUT = b"PING"
REPLY = b"PING:blue\n"
JOBS = {"first": "fork-file-parent", "cold_restart": "fork-file-terminal"}
ELF_SHA256 = {"child": "0ec80afd8bda2dfeb053b787aec76909b0c5ff6f9bb30cbf49c9302e94df4ed2",
              "parent": "ba1c5939ae584f867718f800adfbb8f6a3b58fb22694108a2570396cd4f254f2"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


CASE = {"stdin_base64": base64.b64encode(INPUT).decode("ascii"),
        "expected_stdout_base64": base64.b64encode(REPLY).decode("ascii"),
        "required_file": {"path": CONFIG_PATH, "sha256": digest(CONFIG)}}
