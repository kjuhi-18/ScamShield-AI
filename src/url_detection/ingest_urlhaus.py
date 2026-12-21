
import os
import csv
import io
from datetime import datetime, timezone

import requests
from dotenv import load_dotenv

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy import func

from backend.database import SessionLocal
from backend.models import ThreatIndicator

from src.url_detection.url_normalizer import (
    normalize_url,
    extract_domain,
    generate_url_hash
)


load_dotenv()

SOURCE = "URLhaus"

FEED_URL = (
    "https://urlhaus-api.abuse.ch/v2/"
    "files/exports/{}/recent.csv"
)


def parse_datetime(value):
    """Parse URLhaus timestamps safely."""

    if not value or not value.strip():
        return None

    value = value.strip()

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed

    except ValueError:
        return None


def download_feed(auth_key):
    """Download the authenticated URLhaus CSV feed."""

    url = FEED_URL.format(auth_key)

    print("Connecting to URLhaus...")

    response = requests.get(
        url,
        timeout=(20, 120)
    )

    response.raise_for_status()

    content_type = response.headers.get("Content-Type", "")

    if "text" not in content_type.lower() and "csv" not in content_type.lower():
        raise RuntimeError(
            "Unexpected feed response. Check your Auth-Key and API access."
        )

    if not response.text.strip():
        raise RuntimeError("URLhaus returned an empty feed.")

    print("Feed downloaded successfully.")

    return response.text


def parse_feed(content):
    """Parse URLhaus CSV, skipping comments and detecting its header."""

    lines = content.lstrip("\ufeff").splitlines()

    # Remove blank lines and URLhaus comment/metadata lines.
    data_lines = [
        line for line in lines
        if line.strip() and not line.lstrip().startswith("#")
    ]

    if not data_lines:
        raise RuntimeError(
            "URLhaus feed contains no CSV records. "
            "Check the downloaded response."
        )

    expected_columns = [
    "id",
    "dateadded",
    "url",
    "url_status",
    "last_online",
    "threat",
    "tags",
    "urlhaus_link",
    "reporter"
]

    first_row = next(csv.reader([data_lines[0]]))
    first_row = [
        value.strip().lstrip("\ufeff").lower()
        for value in first_row
    ]

    # Detect whether the first remaining row is a header.
    if "url" in first_row and "url_status" in first_row:
        reader = csv.DictReader(data_lines)
        reader.fieldnames = [
            value.strip().lstrip("\ufeff").lower()
            for value in reader.fieldnames
        ]
    else:
        # Support CSV exports without a header.
        reader = csv.DictReader(
            data_lines,
            fieldnames=expected_columns
        )

    required_columns = {
        "url",
        "url_status",
        "threat",
        "dateadded"
    }

    if not required_columns.issubset(set(reader.fieldnames or [])):
        raise RuntimeError(
            f"Unexpected URLhaus CSV schema: {reader.fieldnames}. "
            f"First data row: {data_lines[0][:200]}"
        )

    records = []
    skipped = 0

    for row in reader:
        try:
            original_url = (row.get("url") or "").strip()

            if not original_url:
                skipped += 1
                continue

            normalized = normalize_url(original_url)
            domain = extract_domain(normalized)
            url_hash = generate_url_hash(normalized)

            status = (row.get("url_status") or "").strip().lower()

            record = {
                "url": original_url,
                "normalized_url": normalized,
                "url_hash": url_hash,
                "domain": domain,
                "source": SOURCE,
                "threat_type": (
                    row.get("threat") or "malware_download"
                ).strip(),
                "first_seen": parse_datetime(row.get("dateadded")),
                "last_seen": parse_datetime(row.get("last_online")),
                "is_active": status == "online",
                "is_verified": True,
                "first_seen": parse_datetime(row.get("dateadded")),
                "last_seen": parse_datetime(row.get("last_online")),
                "updated_at": datetime.now(timezone.utc)
            }

            records.append(record)

        except (ValueError, UnicodeError, TypeError):
            skipped += 1

    return records, skipped




def upsert_records(db, records, batch_size=1000):
    """Deduplicate records and upsert them into PostgreSQL."""

    # Keep one record per source + URL hash.
    unique_records = {}

    for record in records:
        key = (record["source"], record["url_hash"])

        existing = unique_records.get(key)

        if existing is None:
            unique_records[key] = record
        else:
            # Prefer an online record if duplicate entries disagree.
            if record["is_active"]:
                existing["is_active"] = True

            # Preserve the earliest first_seen timestamp.
            dates = [
                value for value in [
                    existing["first_seen"],
                    record["first_seen"]
                ] if value is not None
            ]

            if dates:
                existing["first_seen"] = min(dates)

            # Preserve the latest last_seen timestamp.
            dates = [
                value for value in [
                    existing["last_seen"],
                    record["last_seen"]
                ] if value is not None
            ]

            if dates:
                existing["last_seen"] = max(dates)

    records = list(unique_records.values())

    inserted_or_updated = 0

    for start in range(0, len(records), batch_size):
        batch = records[start:start + batch_size]

        statement = insert(ThreatIndicator).values(batch)

        statement = statement.on_conflict_do_update(
            constraint="uq_threat_source_url_hash",
            set_={
                "url": statement.excluded.url,
                "normalized_url": statement.excluded.normalized_url,
                "domain": statement.excluded.domain,
                "threat_type": statement.excluded.threat_type,
                "is_active": statement.excluded.is_active,
                "is_verified": statement.excluded.is_verified,
                "first_seen": func.coalesce(
                    ThreatIndicator.first_seen,
                    statement.excluded.first_seen
                ),
                "last_seen": func.coalesce(
                    statement.excluded.last_seen,
                    ThreatIndicator.last_seen
                ),
                "updated_at": func.now()
            }
        )

        db.execute(statement)
        inserted_or_updated += len(batch)

    db.commit()

    print(f"Unique records after deduplication: {len(records)}")
    print(f"Duplicate records removed: {len(records) - len(unique_records)}")

    return inserted_or_updated


def ingest_urlhaus():
    """Main URLhaus ingestion workflow."""

    auth_key = os.getenv("URLHAUS_AUTH_KEY")

    if not auth_key:
        raise RuntimeError(
            "URLHAUS_AUTH_KEY is missing from your .env file."
        )

    db = SessionLocal()

    try:
        content = download_feed(auth_key)

        records, skipped = parse_feed(content)

        if not records:
            raise RuntimeError(
                "No valid URL records were found. "
                "Database was not modified."
            )

        total = upsert_records(db, records)

        print("\n" + "=" * 50)
        print("URLHAUS INGESTION COMPLETE")
        print("=" * 50)
        print(f"Records processed : {total}")
        print(f"Records skipped   : {skipped}")
        print(f"Source             : {SOURCE}")
        print("Database           : PostgreSQL")
        print("=" * 50)

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


if __name__ == "__main__":
    try:
        ingest_urlhaus()
    except Exception as e:
        print("\nIMPORT FAILED")
        print("Error type:", type(e).__name__)
        print("Error:", str(e)[:1500])