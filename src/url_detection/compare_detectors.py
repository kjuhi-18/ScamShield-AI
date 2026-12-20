
import csv
import json
from pathlib import Path

from .predict import predict_url
from .url_analyzer import analyze_url


TEST_URLS = [
    "https://chatgpt.com",
    "https://www.google.com",
    "http://192.168.1.10/login",
    "https://example.com/login",
    "https://bit.ly/example",
    "https://example.com/download.exe",
    "https://example.com/%2F%2Fredirect",
]


def compare_url(url: str) -> dict:
    result = {
        "url": url,
        "ml_prediction": None,
        "ml_probability": None,
        "ml_threshold": None,
        "heuristic_score": None,
        "heuristic_level": None,
        "heuristic_indicators": [],
        "signal_alignment": None,
        "errors": [],
    }

    # Run existing Random Forest
    try:
        ml_result = predict_url(url)

        result["ml_prediction"] = ml_result["prediction"]
        result["ml_probability"] = ml_result["phishing_probability"]
        result["ml_threshold"] = ml_result["threshold"]

    except Exception as exc:
        result["errors"].append(f"ML error: {exc}")

    # Run new heuristic analyzer
    try:
        heuristic_result = analyze_url(url)

        result["heuristic_score"] = heuristic_result["risk_score"]
        result["heuristic_level"] = heuristic_result["risk_level"]

        result["heuristic_indicators"] = [
            indicator["name"]
            for indicator in heuristic_result["indicators"]
        ]

    except Exception as exc:
        result["errors"].append(f"Heuristic error: {exc}")

    # Compare signals without combining unlike scores
    ml_prediction = result["ml_prediction"]
    heuristic_level = result["heuristic_level"]

    if ml_prediction is None or heuristic_level is None:
        alignment = "NOT_COMPARABLE"

    elif (
        ml_prediction == "phishing"
        and heuristic_level in {"HIGH", "VERY HIGH"}
    ):
        alignment = "BOTH_RAISE_STRONG_CONCERN"

    elif (
        ml_prediction == "legitimate"
        and heuristic_level == "LOW"
    ):
        alignment = "BOTH_SHOW_LOW_RISK_SIGNALS"

    else:
        alignment = "MIXED_OR_INCONCLUSIVE"

    result["signal_alignment"] = alignment

    return result


def main():
    results = []

    print("\n" + "=" * 85)
    print("SCAMSHIELD AI - ML vs HEURISTIC COMPARISON")
    print("=" * 85)

    for url in TEST_URLS:
        result = compare_url(url)
        results.append(result)

        print(f"\nURL: {url}")

        print(
            "Random Forest:",
            result["ml_prediction"],
            "| Probability:",
            result["ml_probability"],
            "| Threshold:",
            result["ml_threshold"],
        )

        print(
            "Heuristic:",
            result["heuristic_score"],
            "/ 100",
            "| Level:",
            result["heuristic_level"],
        )

        print("Alignment:", result["signal_alignment"])

        if result["heuristic_indicators"]:
            print(
                "Indicators:",
                ", ".join(result["heuristic_indicators"])
            )
        else:
            print("Indicators: None")

        if result["errors"]:
            for error in result["errors"]:
                print("ERROR:", error)

        print("-" * 85)

    # Save detailed JSON report
    output_dir = Path("reports")
    output_dir.mkdir(exist_ok=True)

    json_path = output_dir / "detector_comparison.json"

    with json_path.open("w", encoding="utf-8") as file:
        json.dump(results, file, indent=4)

    # Save summary CSV
    csv_path = output_dir / "detector_comparison.csv"

    with csv_path.open("w", newline="", encoding="utf-8") as file:
        fieldnames = [
            "url",
            "ml_prediction",
            "ml_probability",
            "ml_threshold",
            "heuristic_score",
            "heuristic_level",
            "heuristic_indicators",
            "signal_alignment",
            "errors",
        ]

        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for result in results:
            row = result.copy()
            row["heuristic_indicators"] = ", ".join(
                row["heuristic_indicators"]
            )
            row["errors"] = " | ".join(row["errors"])
            writer.writerow(row)

    print("\nComparison completed.")
    print("JSON report:", json_path)
    print("CSV report:", csv_path)


if __name__ == "__main__":
    main()
