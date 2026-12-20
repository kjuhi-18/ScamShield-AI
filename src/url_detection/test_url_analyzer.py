
from url_analyzer import analyze_url


TEST_URLS = [
    "https://chatgpt.com",
    "https://www.google.com",
    "http://192.168.1.10/login",
    "https://example.com/login",
    "https://bit.ly/example",
    "https://example.com/download.exe",
    "https://example.com/%2F%2Fredirect",
]


def run_tests():
    print("=" * 65)
    print("SCAMSHIELD AI - URL INTELLIGENCE TESTS")
    print("=" * 65)

    for url in TEST_URLS:
        print("\nURL:", url)

        try:
            result = analyze_url(url)

            print("Risk Score:", result["risk_score"], "/ 100")
            print("Risk Level:", result["risk_level"])

            if result["indicators"]:
                print("Detected Indicators:")

                for indicator in result["indicators"]:
                    print(
                        f"  - {indicator['name']}: "
                        f"+{indicator['points']} points"
                    )
                    print(f"    {indicator['description']}")
            else:
                print("Detected Indicators: None")

        except ValueError as error:
            print("Invalid URL:", error)

        print("-" * 65)


if __name__ == "__main__":
    run_tests()
