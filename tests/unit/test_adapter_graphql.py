from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from BUGBOUNTY_AGENT.tools.adapters.graphql import run_graphql_cop, detect_graphql_endpoints

def test_run_graphql_cop_argv(tmp_path):
    mock_result = MagicMock(exit_code=0, argv=["graphql-cop"])
    with patch("BUGBOUNTY_AGENT.tools.adapters.graphql.which_or_raise", return_value="graphql-cop"), \
         patch("BUGBOUNTY_AGENT.tools.adapters.graphql.run_tool", return_value=mock_result) as mock_run:
        run_graphql_cop("https://example.com/graphql", tmp_path)
        argv = mock_run.call_args[0][0]
        assert "-t" in argv
        assert "https://example.com/graphql" in argv

def test_detect_graphql_endpoints_finds_common_paths():
    urls = [
        "https://example.com/api/users",
        "https://example.com/graphql",
        "https://example.com/v1/graphql",
        "https://example.com/api/v2",
    ]
    found = detect_graphql_endpoints(urls)
    assert "https://example.com/graphql" in found
    assert "https://example.com/v1/graphql" in found
    assert "https://example.com/api/users" not in found

def test_graphql_cop_raises_when_binary_missing(tmp_path):
    with patch("BUGBOUNTY_AGENT.tools.adapters.graphql.which_or_raise",
               side_effect=FileNotFoundError("graphql-cop")):
        with pytest.raises(FileNotFoundError, match="graphql-cop"):
            run_graphql_cop("https://example.com/graphql", tmp_path)
