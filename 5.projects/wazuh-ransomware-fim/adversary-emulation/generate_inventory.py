import csv
import random
import string
from datetime import datetime, timedelta
from pathlib import Path

"""
Synthetic Logistics Data Generator for Wazuh FIM Lab.
Populates the target directory with realistic Perpetual Inventory (PI) and
Good Faith Receiving (GFR) CSV files using exclusive file creation ('x')
and initializes the '.fim_lab_target' safety marker.
"""

# Environment configuration
TARGET_DIR = Path(r"C:\Logistics_Data")
MARKER_FILE = ".fim_lab_target"
NUM_FILES = 30


def setup_directory(directory_path: Path) -> None:
    """Creates the target directory if needed and initializes the safety marker."""
    directory_path.mkdir(parents=True, exist_ok=True)
    marker_path = directory_path / MARKER_FILE
    if not marker_path.exists():
        marker_path.write_text(
            "Authorized FIM lab target directory. Safe for non-destructive emulation.\n",
            encoding="utf-8",
        )
        print(f"[+] Safety marker initialized: {marker_path}")
    print(f"[+] Target directory ready: {directory_path}")


def generate_sku() -> str:
    """Generates a standard 8-character alphanumeric logistics SKU."""
    return "".join(random.choices(string.ascii_uppercase + string.digits, k=8))


def generate_pi_report(filepath: Path) -> bool:
    """Generates a synthetic Perpetual Inventory reconciliation CSV using exclusive creation."""
    headers = ["Timestamp", "SKU", "System_Qty", "Physical_Qty", "Variance", "Location_Zone"]
    zones = ["Chilled_A", "Chilled_B", "Ambient_C", "Frozen_D"]

    try:
        with open(filepath, mode="x", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(headers)

            for _ in range(random.randint(50, 150)):
                sys_qty = random.randint(10, 500)
                phys_qty = sys_qty + random.randint(-5, 5)
                writer.writerow([
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    generate_sku(),
                    sys_qty,
                    phys_qty,
                    phys_qty - sys_qty,
                    random.choice(zones),
                ])
        return True
    except FileExistsError:
        print(f"[-] Skipped (already exists): {filepath.name}")
        return False


def generate_gfr_intake(filepath: Path) -> bool:
    """Generates a synthetic Good Faith Receiving (GFR) intake CSV using exclusive creation."""
    headers = ["Date", "Supplier_ID", "Pallet_Count", "Status", "QA_Check"]
    statuses = ["Cleared", "Pending", "Quarantine"]

    try:
        with open(filepath, mode="x", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(headers)

            for _ in range(random.randint(20, 80)):
                writer.writerow([
                    (datetime.now() - timedelta(days=random.randint(0, 30))).strftime("%Y-%m-%d"),
                    f"SUP-{random.randint(1000, 9999)}",
                    random.randint(1, 33),
                    random.choice(statuses),
                    random.choice(["Pass", "Fail", "N/A"]),
                ])
        return True
    except FileExistsError:
        print(f"[-] Skipped (already exists): {filepath.name}")
        return False


def main() -> None:
    setup_directory(TARGET_DIR)
    print(f"[*] Generating {NUM_FILES} synthetic logistics CSV files...")

    created_count = 0
    for i in range(NUM_FILES):
        file_type = random.choice(["PI_Reconciliation", "GFR_Intake"])
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{file_type}_{timestamp}_{i:03d}.csv"
        filepath = TARGET_DIR / filename

        if file_type == "PI_Reconciliation":
            if generate_pi_report(filepath):
                created_count += 1
        else:
            if generate_gfr_intake(filepath):
                created_count += 1

    print(f"[+] Generation complete. {created_count} files ready for FIM testing in {TARGET_DIR}")


if __name__ == "__main__":
    main()