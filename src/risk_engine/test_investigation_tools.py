
from src.risk_engine.investigation_tools import (
    get_available_tools,
    run_investigation_tool
)


def test_available_tools():
    tools = get_available_tools()

    names = [tool["name"] for tool in tools]

    assert "url_structure_inspector" in names
    assert "threat_intelligence_lookup" in names

    print("Available tools:", names)


def test_google_inspection():
    result = run_investigation_tool(
        "url_structure_inspector",
        {"url": "https://www.google.com"}
    )

    assert result["status"] == "success"
    assert result["hostname"] == "www.google.com"
    assert result["uses_https"] is True
    assert result["is_ip_address"] is False

    print("Google inspection:", result)


def test_private_ip_detection():
    result = run_investigation_tool(
        "url_structure_inspector",
        {"url": "http://192.168.1.10/login"}
    )

    assert result["is_ip_address"] is True
    assert result["is_public_ip"] is False

    print("Private IP inspection:", result)


def test_unregistered_tool():
    try:
        run_investigation_tool(
            "arbitrary_python_execution",
            {"url": "https://www.google.com"}
        )
    except ValueError:
        print("Unregistered tool correctly rejected.")
    else:
        raise AssertionError("Unregistered tool was allowed.")

def test_dns_tool_registration():
    tools = get_available_tools()
    tool_names = [tool["name"] for tool in tools]

    assert "dns_investigator" in tool_names

    result = run_investigation_tool(
        "dns_investigator",
        {"url": "https://example.com"}
    )

    assert result["tool"] == "dns_investigator"
    assert result["status"] in ("success", "failed")

    print("DNS tool registration passed.")
if __name__ == "__main__":
    test_available_tools()
    test_google_inspection()
    test_private_ip_detection()
    test_unregistered_tool()

    print("\nAll investigation tool tests passed!")
