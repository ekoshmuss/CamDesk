"""Local CamDesk discovery. Requires installed CamDesk 0.4.1+ and Python 3."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit


def discover(app):
    if not app.is_file():
        raise ValueError("CamDesk 0.4.1+ не установлен.")
    result = subprocess.run(
        [str(app), "--local-discovery"], timeout=15,
        stdout=subprocess.PIPE, check=True,
    )
    return json.loads(result.stdout)


def main():
    parser = argparse.ArgumentParser(description="Локальный поиск CamDesk")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    app = Path(os.environ["LOCALAPPDATA"]) / "Programs" / "CamDesk Preview" / "CamDesk.exe"
    try:
        report = discover(app)
        if args.json:
            print(json.dumps(report))
            return
        print("Интерфейсы:", report["Sent"], "Ошибки отправки:", report["Failed"])
        for warning in (report.get("Diagnostics") or []) + (report.get("Warnings") or []):
            print(warning, file=sys.stderr)
        for item in report["Devices"]:
            fields = [item["Source"], item.get("Kind"), item["Name"], item["Hardware"],
                      urlsplit(item["URL"]).hostname or item.get("ReportedIP") or "Без IP", item["MAC"]]
            print(" | ".join("".join(c for c in str(s) if c.isprintable()) for s in fields if s))
        for item in report.get("Unconfirmed") or []:
            print("WS-Discovery (ONVIF не подтверждён)", item["IP"],
                  ", ".join(item["Types"] or []) or "Тип не указан", item["Packets"], sep=" | ")
        if not report["Devices"]:
            print("Ответов от камер и регистраторов нет.")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit("Ошибка локального поиска CamDesk: " + str(exc))


if __name__ == "__main__":
    main()
