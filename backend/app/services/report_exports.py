"""Generate bounded reports with a formula-safe spreadsheet representation."""

import csv
import io
import json
import unicodedata
from collections.abc import Iterable

from fastapi import Response

from app.schemas.intelligence import ReportFormat


def _csv_cell(value):
    if not isinstance(value, str):
        return value
    visible_start = next((char for char in value if not char.isspace() and not unicodedata.category(char).startswith("C")), "")
    if visible_start in {"=", "+", "-", "@"} or value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value


def report_response(
    name: str, format: ReportFormat, payload: dict, columns: tuple[str, ...], rows: Iterable[Iterable],
) -> Response:
    headers = {
        "Content-Disposition": f'attachment; filename="{name}.{format}"',
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }
    if format == "json":
        return Response(json.dumps(payload, allow_nan=False), media_type="application/json", headers=headers)
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(columns)
    writer.writerows(tuple(_csv_cell(cell) for cell in row) for row in rows)
    return Response(buffer.getvalue(), media_type="text/csv", headers=headers)


def report_content(model):
    return {200: {"model": model, "content": {"text/csv": {"schema": {"type": "string"}}}}}
