
import requests
from datetime import datetime, timezone

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy import func

from backend.database import SessionLocal
from backend.models import ThreatIndicator

from src.url_detection.url_normalizer import (
    normalize_url,
    extract_domain,
    generate_url_hash
)


SOURCE = "OpenPhish"

FEED_URL = (
    "https://raw.githubusercontent.com/"
    "openphish/public_feed/refs/heads/main/feed.txt"
)


def download_feed():
    """Download the OpenPhish community phishing feed."""

    print("Connecting to OpenPhish...")

    response = requests.get(
        FEED_URL,
        timeout=(20, 120),
        headers={"User-Agent": "ScamShield-AI/1.0"}
    )

    response.raise_for_status()

    content = response.text.strip()

    if not content:
        raise RuntimeError("OpenPhish returned an empty feed.")

    if "<html" in content[:500].lower():
        raise RuntimeError(
            "Unexpected HTML response instead of a URL feed."
        )

    print("Feed downloaded successfully.")

    return content


def parse_feed(content):
    """Convert feed URLs into database records."""

    records = []
    skipped = 0

    for line in content.splitlines():

        original_url = line.strip()

        if not original_url or original_url.startswith("#"):
            continue

        try:
            normalized = normalize_url(original_url)
            domain = extract_domain(normalized)
            url_hash = generate_url_hash(normalized)

            record = {
                "url": original_url,
                "normalized_url": normalized,
                "url_hash": url_hash,
                "domain": domain,
                "source": SOURCE,
                "threat_type": "phishing",
                "is_active": True,
                "is_verified": True,
                "first_seen": None,
                "last_seen": None,
                "updated_at": datetime.now(timezone.utc)
            }

            records.append(record)

        except (ValueError, UnicodeError, TypeError):
            skipped += 1

    if not records:
        raise RuntimeError(
            "No valid URLs found. Database was not modified."
        )

    return records, skipped


def upsert_records(db, records, batch_size=1000):
    """Deduplicate and insert/update OpenPhish indicators."""

    unique_records = {}

    for record in records:

        key = (record["source"], record["url_hash"])

        # Keep only one record per source and URL hash.
        unique_records[key] = record

    duplicate_count = len(records) - len(unique_records)
    records = list(unique_records.values())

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
                "is_active": True,
                "is_verified": True,
                "updated_at": func.now()
            }
        )

        db.execute(statement)

    db.commit()

    print(f"Duplicate records removed: {duplicate_count}")

    return len(records)


def ingest_openphish():

    db = SessionLocal()

    try:
        content = download_feed()

        records, skipped = parse_feed(content)

        total = upsert_records(db, records)

        print("\n" + "=" * 50)
        print("OPENPHISH INGESTION COMPLETE")
        print("=" * 50)
        print(f"Records processed : {total}")
        print(f"Records skipped   : {skipped}")
        print(f"Source             : {SOURCE}")
        print("Threat type        : phishing")
        print("Database           : PostgreSQL")
        print("=" * 50)

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


if __name__ == "__main__":
    ingest_openphish()
