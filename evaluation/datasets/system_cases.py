"""Generate the held-out OpenSSH system benchmark with simulated inventory."""

import argparse
from collections import Counter
import json
from pathlib import Path


ADVISORIES = (
    ("CVE-2024-6387", "sshd login timeout advisory", "sshd",
     "https://www.openssh.org/txt/release-9.8", "9.8p1",
     "The Portable OpenSSH sshd issue covers 8.5p1 through 9.7p1.",
     (("8.5p1", "affected", {}), ("9.7p1", "affected", {}),
      ("9.8p1", "not_affected", {}), ("9.9p1", "not_affected", {}),
      ("9.7p1", "not_affected", {"component": "ssh"}))),
    ("CVE-2025-26466", "SSH daemon denial-of-service advisory", "sshd",
     "https://www.openssh.org/txt/release-9.9p2", "9.9p2",
     "The sshd issue covers 9.5p1 through 9.9p1 and was fixed in 9.9p2.",
     (("9.5p1", "affected", {}), ("9.9p1", "affected", {}),
      ("9.9p2", "not_affected", {}), ("10.0p1", "not_affected", {}),
      ("9.9p1", "not_affected", {"component": "ssh"}))),
    ("CVE-2025-26465", "VerifyHostKeyDNS advisory", "ssh",
     "https://www.openssh.org/txt/release-9.9p2", "9.9p2",
     "The ssh client issue covers 6.8p1 through 9.9p1 when VerifyHostKeyDNS is enabled.",
     (("9.5p1", "affected", {"VerifyHostKeyDNS": True}),
      ("9.9p1", "not_affected", {"VerifyHostKeyDNS": False}),
      ("9.8p1", "insufficient_evidence", {}),
      ("9.9p2", "not_affected", {"VerifyHostKeyDNS": True}),
      ("9.9p1", "not_affected", {"component": "sshd"}))),
    ("CVE-2025-32728", "DisableForwarding advisory", "sshd",
     "https://www.openssh.org/txt/release-10.0", "10.0p1",
     "OpenSSH 7.4 through 9.9 could fail to block X11 and agent forwarding despite DisableForwarding. The fix is in 10.0.",
     (("9.7p1", "affected", {"DisableForwarding": True, "X11Forwarding": True}),
      ("9.9p1", "affected", {"DisableForwarding": True, "AllowAgentForwarding": True}),
      ("9.8p1", "insufficient_evidence", {}),
      ("10.0p1", "not_affected", {"DisableForwarding": True, "AllowAgentForwarding": True}),
      ("9.9p1", "not_affected", {"component": "ssh"}))),
    ("CVE-2023-48795", "Terrapin advisory", "sshd",
     "https://www.openssh.org/txt/release-9.6", "9.6p1",
     "OpenSSH 9.6 implements strict KEX. The protection requires support on both ends of the SSH connection.",
     (("9.5p1", "affected", {"chacha20_poly1305_in_use": True, "peer_supports_strict_kex": False}),
      ("9.6p1", "not_affected", {"strict_kex_negotiated": True}),
      ("9.6p1", "insufficient_evidence", {}),
      ("9.7p1", "not_affected", {"strict_kex_negotiated": True}),
      ("9.8p1", "insufficient_evidence", {"peer_supports_strict_kex": False}))),
)


def observation(version, device_id="SSH-A", component="sshd", *, running=True,
                status="collected", configuration=None, package_version=None):
    return {
        "device_id": device_id, "boot_id": "mock-system-benchmark",
        "management_ip": "192.0.2.11" if device_id.endswith("-B") else "192.0.2.10",
        "collection_status": status, "os": {"name": "Linux"},
        "software": [{
            "product_id": "openssh", "component": component, "version": version,
            "running": running, "configuration": configuration or {}, "package_version": package_version,
        }],
    }


def build_cases():
    cases = []

    def add(group, scenario, inventory, questions, expected, *, device_id=None):
        for index, question in enumerate(questions, 1):
            body = {"question": question}
            if device_id is not None:
                body["device_id"] = device_id
            cases.append({"id": f"{scenario}-{index}", "scenario": scenario, "group": group,
                          "inventory_origin": "simulated", "inventory": inventory,
                          "request": body, "expected": expected})

    for version in ("9.5p1", "9.6p1", "9.7p1", "9.8p1", "9.9p1"):
        expected = {"inventory_status": "ready", "device_id": "SSH-A", "observed_version": version}
        add("upgrade_assessment", f"single-{version}", [observation(version)], (
            "What version is our SSH server running, and does it need to be upgraded?",
            "Which OpenSSH release is running on our SSH server, and should we patch it?",
        ), expected)
        add("upgrade_assessment", f"named-{version}",
            [observation(version), observation("9.9p2", "SSH-B")], (
                "What SSH version is running on SSH-A, and is an upgrade warranted?",
                "Could you check the running OpenSSH version and upgrade advice for SSH-A?",
            ), expected)
        add("upgrade_assessment", f"running-vs-package-{version}",
            [observation(version, package_version="10.0p1")], (
                "The package was updated. What version is our SSH server actually running, and should we upgrade?",
                "Our SSH server might still be running the old binary. What version do you see, and does it need a patch?",
            ), expected)

    for cve, topic, component, url, fixed, basis, states in ADVISORIES:
        for index, (version, verdict, facts) in enumerate(states, 1):
            observed_component = facts.get("component", component)
            configuration = {key: value for key, value in facts.items() if key != "component"}
            service = "SSH server" if observed_component == "sshd" else "SSH client"
            device = "SSH-A" if observed_component == "sshd" else "CLIENT-A"
            expected = {
                "inventory_status": "ready", "device_id": device, "observed_version": version,
                "verdict": verdict, "cve": cve, "label_source": url, "label_basis": basis,
                "fixed_version": fixed if verdict == "affected" else None,
            }
            # The exact-CVE question exercises structured routing. The other phrasing
            # asks the same thing in a different order while retaining the advisory ID.
            add("advisory_check", f"{cve.lower()}-state{index}",
                [observation(version, device, observed_component, configuration=configuration)], (
                    f"What version is our {service} running, and do we need to upgrade for {cve}?",
                    f"Can you check the running version on {device} and tell me if the {topic} ({cve}) still applies?",
                ), expected, device_id=device)

    gap_scenarios = (
        ("two-servers", [observation("9.7p1"), observation("9.8p1", "SSH-B")], "ambiguous", None),
        ("two-same-version", [observation("9.7p1"), observation("9.7p1", "SSH-B")], "ambiguous", None),
        ("two-running-components", [observation("9.7p1")], "ambiguous", None),
        ("unknown-device", [observation("9.7p1")], "unknown_device", "SSH-B"),
        ("empty-inventory", [], "unknown_device", None),
        ("missing-version", [observation(None)], "incomplete", None),
        ("stopped-daemon", [observation("9.7p1", running=False)], "incomplete", None),
        ("partial-snapshot", [observation("9.7p1", status="partial")], "incomplete", None),
        ("failed-snapshot", [observation("9.8p1", status="error")], "incomplete", None),
        ("only-client", [observation("9.7p1", component="ssh")], "incomplete", "SSH-A"),
    )
    for name, inventory, status, device_id in gap_scenarios:
        if name == "two-running-components":
            inventory[0]["software"].append({"product_id": "openssh", "component": "sshd", "version": "9.8p1", "running": True})
        add("inventory_gap", name, inventory, (
            "What version is our SSH server running, and does it need to be upgraded?",
            "Does our SSH server have a running daemon, and should it be upgraded?",
        ), {"inventory_status": status, "verdict": "insufficient_evidence"}, device_id=device_id)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    cases = build_cases()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in cases), encoding="utf-8")
    print(dict(Counter(item["group"] for item in cases)))
    print(f"{len(cases)} requests over {len({item['scenario'] for item in cases})} scenarios")


if __name__ == "__main__":
    main()
