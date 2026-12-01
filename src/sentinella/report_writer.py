import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal


class ReportWriter:
    """Writes explicitly requested JSON reports without overwriting existing files."""

    def __init__(self, directory: Path | None = None):
        self.directory = directory if directory is not None else Path.cwd() / "reports"

    def save(
        self,
        report_type: Literal["ip", "domain"],
        identifier: str,
        data: dict[str, Any],
    ) -> Path:
        self.directory.mkdir(parents=True, exist_ok=True)
        slug = re.sub(r"[^a-zA-Z0-9.-]+", "-", identifier).strip(".-").lower()
        slug = (slug[:64] or "report")
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        filename = f"{report_type}-{slug}-{timestamp}-{uuid.uuid4().hex[:8]}.json"
        destination = self.directory / filename
        temporary = self.directory / f".{filename}.tmp"
        content = json.dumps(
            {
                "report_type": report_type,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "data": data,
            },
            ensure_ascii=False,
            indent=2,
        )
        temporary.write_text(content + "\n", encoding="utf-8")
        os.replace(temporary, destination)
        return destination
