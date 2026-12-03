import os
import time
import base64
from pathlib import Path

"""
DISCLAIMER: This script is for educational, defensive, and authorized lab testing only.
It simulates ransomware file-system activity for File Integrity Monitoring (FIM) using
non-destructive Base64 encoding (not cryptographic encryption).
"""

# Target configuration
TARGET_DIR = Path(r"C:\Logistics_Data")
EXTENSION = ".locked"
NOTE_NAME = "URGENT_RESTORE_DATA.txt"
MARKER_FILE = ".fim_lab_target"


def validate_target_directory(directory: Path) -> bool:
    """Blocks root/home paths and verifies the .fim_lab_target safety marker exists."""
    resolved = directory.resolve()
    home_dir = Path.home().resolve()

    if not resolved.exists() or not resolved.is_dir():
        print(f"[-] Target directory does not exist: {resolved}")
        return False

    # Prevent accidental execution on root drives or user home directory
    if resolved == resolved.parent or resolved == home_dir:
        print(f"[!] Safety block: Refusing to run on sensitive path: {resolved}")
        return False

    if not (resolved / MARKER_FILE).is_file():
        print(f"[!] Safety block: Missing '{MARKER_FILE}' marker in {resolved}.")
        print("    Run generate_inventory.py first to initialize the lab directory.")
        return False

    return True


def emulate_ransomware_file(filepath: Path) -> bool:
    """Creates a non-destructive Base64-encoded .locked copy while preserving the original file."""
    new_filepath = Path(f"{filepath}{EXTENSION}")
    try:
        with open(filepath, "rb") as src:
            encoded_data = base64.b64encode(src.read())

        # Exclusive creation ('xb') prevents overwriting existing .locked files
        with open(new_filepath, "xb") as dst:
            dst.write(encoded_data)

        print(f"[!] Emulated locked copy created: {new_filepath.name}")
        return True
    except FileExistsError:
        print(f"[-] Skipped (already exists): {new_filepath.name}")
        return False
    except PermissionError:
        print(f"[-] Permission denied: {filepath}")
        return False
    except Exception as e:
        print(f"[-] Error processing {filepath}: {e}")
        return False


def drop_ransom_note(directory: Path) -> None:
    """Drops a simulated logistics-focused ransom note."""
    note_path = directory / NOTE_NAME
    note_content = """=========================================================
⚠️ CRITICAL ALERT: LOGISTICS NETWORK COMPROMISED ⚠️
=========================================================

All Perpetual Inventory (PI) reconciliations, stock
movements, and Good Faith Receiving (GFR) records have
been targeted in this controlled SOC laboratory simulation.

Note: Original files remain intact. .locked copies are
Base64-encoded for safe File Integrity Monitoring (FIM)
testing in Wazuh.

Analyze the FIM alerts in your Wazuh dashboard and
document the exact timeline of the attack.
=========================================================
"""
    with open(note_path, "w", encoding="utf-8") as note:
        note.write(note_content)
    print(f"\n[+] Ransom note dropped: {NOTE_NAME}")


def main() -> None:
    print(f"[*] Starting non-destructive Ransomware FIM emulation in {TARGET_DIR}...")
    time.sleep(2)

    if not validate_target_directory(TARGET_DIR):
        return

    processed_count = 0
    for root, _, files in os.walk(TARGET_DIR):
        for file in files:
            if not file.endswith(EXTENSION) and file not in (NOTE_NAME, MARKER_FILE):
                filepath = Path(root) / file
                if emulate_ransomware_file(filepath):
                    processed_count += 1
                    # 0.5s delay to generate sequential, realistic FIM logs
                    time.sleep(0.5)

    drop_ransom_note(TARGET_DIR)
    print(f"\n[*] Emulation complete. {processed_count} operational files emulated.")
    print("[*] Check the Wazuh dashboard (Integrity Monitoring) to begin triage.")


if __name__ == "__main__":
    main()