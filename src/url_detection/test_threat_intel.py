
from backend.database import SessionLocal
from src.url_detection.threat_intel import check_url_threat_intel


test_urls = [
    "https://google.com",
    "https://example.com/login",
    "https://chatgpt.com"
]


def main():
    db = SessionLocal()

    try:
        for url in test_urls:
            print("\n" + "=" * 60)
            print("Testing:", url)

            result = check_url_threat_intel(db, url)

            print("Verdict:", result["verdict"])
            print("Status:", result["status"])
            print("Exact matches:", result["exact_match_count"])
            print("Domain matches:", result["domain_match_count"])
            print("Message:", result["message"])

    except Exception as error:
        print("Threat intelligence lookup failed:", error)
        raise

    finally:
        db.close()


if __name__ == "__main__":
    main()
