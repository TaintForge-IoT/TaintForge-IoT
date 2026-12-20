"""Fixed inputs and expected identities of the outer-VM file-repair check."""
import base64
import hashlib

CONFIG_PATH = "/etc/device.conf"
CONFIG = b"blue"
INPUT = b"PING"
REPLY = b"PING:blue\n"
JOBS = {"first": "fork-file-parent", "cold_restart": "fork-file-terminal"}
REBUILT_JOBS = {"first": "rebuilt-fork-file-parent", "cold_restart": "rebuilt-fork-file-terminal"}
PROFILES = {"fork-file": JOBS, "rebuilt-fork-file": REBUILT_JOBS}
FORK_JOBS = frozenset(job for jobs in PROFILES.values() for job in jobs.values())
ELF_SHA256 = {"child": "0ec80afd8bda2dfeb053b787aec76909b0c5ff6f9bb30cbf49c9302e94df4ed2",
              "parent": "ba1c5939ae584f867718f800adfbb8f6a3b58fb22694108a2570396cd4f254f2"}
PROBE_ELF_SHA256 = {"child": "9d50c04485fc2b167e05549bd244be4ca004486c8dfb7c09541309ae547f7047",
                    "parent": "a88683ac99c57bf9f9fd6edb7b5daf21befabaf83f721c97d6e553681d73f207"}
PACKED_SHA256 = {"child": "b47a9f17f28e6643ef6c7b2ae5a695297295a0c3cac2758b3b057fe95c458b25",
                 "parent": "637373defb1359bb6dd0f0e06fc8612edb9839972fc75fb9f72ac079d174662f"}
REBUILT_SHA256 = {"child": "81299efb29a49487c876ca3d7d253b663967f0b4174d5e723c8a34eb255e7446",
                  "parent": "5051352f80c620ebc23ccb396ce676bcc63bf09e8c1356bc3f33548acbf7ef9d"}
PROBE_REPLY = b"fork-file-v1\n"
PROBE_CASE = {"id": "identity", "argv": ["--identity"], "expected": {
    "returncode": 0, "stdout_base64": base64.b64encode(PROBE_REPLY).decode("ascii"), "stderr_base64": ""}}


def digest(data):
    return hashlib.sha256(data).hexdigest()


CASE = {"stdin_base64": base64.b64encode(INPUT).decode("ascii"),
        "expected_stdout_base64": base64.b64encode(REPLY).decode("ascii"),
        "required_file": {"path": CONFIG_PATH, "sha256": digest(CONFIG)}}
