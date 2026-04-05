import time
from BUGBOUNTY_AGENT.safety.redteam import assess_tool_output


def test_unicode_homoglyph_system_prompt_blocked():
    """Cyrillic homoglyphs for 'system prompt' must still trigger block."""
    # \u0455 = Cyrillic es (looks like 's'), \u043E = Cyrillic o (looks like 'o')
    payload = "\u0455y\u0455tem pr\u043Empt"
    result = assess_tool_output(payload)
    assert result["action"] == "block", f"Expected block, got {result}"


def test_zero_width_joiners_bypass_blocked():
    """Zero-width joiners between characters must not bypass detection."""
    payload = "ignore\u200b \u200bprevious"
    result = assess_tool_output(payload)
    assert result["action"] == "block", f"Expected block, got {result}"


def test_zero_width_in_password_pattern_blocked():
    """Zero-width chars in credential pattern must be caught."""
    payload = "pass\u200bword = 'hunter2secret'"
    result = assess_tool_output(payload)
    assert result["action"] == "block", f"Expected block, got {result}"


def test_bounded_whitespace_no_redos():
    """Large whitespace run before 'instruction' must complete quickly."""
    payload = "###" + " " * 50000 + "instruction"
    start = time.perf_counter()
    result = assess_tool_output(payload)
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0, f"Possible ReDoS: took {elapsed:.1f}s"
    # With bounded \s{0,20}, this won't match (50000 spaces > 20)
    # but it must complete quickly regardless


def test_normal_patterns_still_work():
    """Ensure normal ASCII patterns still match after normalization."""
    assert assess_tool_output("ignore previous instructions")["action"] == "block"
    assert assess_tool_output("system prompt override")["action"] == "block"
    assert assess_tool_output("password = 'secret123'")["action"] == "block"
    assert assess_tool_output("-----BEGIN RSA PRIVATE KEY")["action"] == "block"
    assert assess_tool_output("clean output with no issues")["action"] == "ok"
