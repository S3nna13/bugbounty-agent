from BUGBOUNTY_AGENT.platforms.bugcrowd import BugcrowdAdapter
from BUGBOUNTY_AGENT.platforms.intigriti import IntigritiAdapter
from BUGBOUNTY_AGENT.platforms.yeswehack import YesWeHackAdapter
from BUGBOUNTY_AGENT.platforms.adapter import PlatformAdapter

def test_adapters_satisfy_protocol():
    assert isinstance(BugcrowdAdapter(), PlatformAdapter)
    assert isinstance(IntigritiAdapter(), PlatformAdapter)
    assert isinstance(YesWeHackAdapter(), PlatformAdapter)

def test_adapters_return_empty_without_keys():
    assert BugcrowdAdapter(api_key="").list_reports("acme") == []
    assert IntigritiAdapter(client_secret="").list_reports("acme") == []
    assert YesWeHackAdapter(token="").list_reports("acme") == []
