"""Rich + prompt_toolkit interactive REPL for bb-agent chat."""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rich.console import Console

    from BUGBOUNTY_AGENT.chat.agent import ChatAgent
    from BUGBOUNTY_AGENT.chat.session import SessionStore


def run_repl(
    *,
    data_dir: Path,
    scope_yaml: str | None = None,
    session_id: str | None = None,
    model: str = "claude-opus-4-6",
) -> None:
    """Start the interactive natural-language chat REPL."""
    # Check optional deps
    try:
        import prompt_toolkit  # noqa: F401
        from prompt_toolkit import PromptSession
        from prompt_toolkit.history import FileHistory
        from rich.console import Console
        from rich.markdown import Markdown
        from rich.panel import Panel
        from rich.table import Table  # noqa: F401
    except ImportError:
        print(
            "Missing 'chat' extras. Install with: pip install 'bugbounty-agent[chat]'",
            file=sys.stderr,
        )
        sys.exit(1)

    from BUGBOUNTY_AGENT.chat.agent import ChatAgent
    from BUGBOUNTY_AGENT.chat.session import SessionStore
    from BUGBOUNTY_AGENT.evidence.store import EvidenceStore
    from BUGBOUNTY_AGENT.policy.audit import AuditLog

    console = Console()
    data_dir.mkdir(parents=True, exist_ok=True)
    store = EvidenceStore(data_dir)
    audit = AuditLog(data_dir / "audit.jsonl")
    session_store = SessionStore(store.db_path)

    # Load or create session
    session = None
    if session_id:
        session = session_store.load_session(session_id)
        if session is None:
            console.print(f"[yellow]Session {session_id} not found. Starting new session.[/yellow]")

    if session is None:
        ts = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        session = session_store.create_session(f"chat-{ts}", model=model)

    # Create agent
    agent = ChatAgent(
        session=session,
        session_store=session_store,
        store=store,
        audit=audit,
        data_dir=data_dir,
        model=model,
    )

    # Auto-load scope if provided
    if scope_yaml:
        with console.status(f"Loading scope from {scope_yaml}..."):
            result = agent.load_scope(scope_yaml)
        console.print(Panel(result, title="[green]Scope Loaded[/green]", border_style="green"))

    # Print welcome banner
    console.print(
        Panel(
            f"[bold cyan]bb-agent chat[/bold cyan]  |  session: [dim]{session.id[:8]}[/dim]  |  model: {model}\n\n"
            "[dim]Type naturally. Special commands: /scope <path>  /sessions  /resume <id>  /findings  /report  /quit[/dim]",
            title="Bug Bounty Agent",
            border_style="cyan",
        )
    )

    # Show history if resuming
    if session_id and session.messages:
        console.print(f"[dim]Resumed session with {len(session.messages)} messages.[/dim]\n")

    # Setup prompt_toolkit session with history file
    history_file = data_dir / f"chat_history_{session.id[:8]}.txt"
    history_file.touch(exist_ok=True)
    history_file.chmod(0o600)
    pt_session: PromptSession = PromptSession(history=FileHistory(str(history_file)))

    while True:
        try:
            user_input = pt_session.prompt("You: ").strip()
        except (KeyboardInterrupt, EOFError):
            console.print("\n[dim]Goodbye.[/dim]")
            break

        if not user_input:
            continue

        # Handle slash commands
        if user_input.startswith("/"):
            _handle_slash_command(user_input, agent, session_store, console, data_dir)
            continue

        # Send to LLM
        with console.status("[cyan]Thinking...[/cyan]"):
            response = agent.chat(user_input)

        console.print(
            Panel(
                Markdown(response),
                title="[cyan]Assistant[/cyan]",
                border_style="cyan",
                padding=(0, 1),
            )
        )


def _handle_slash_command(
    cmd: str,
    agent: ChatAgent,
    session_store: SessionStore,
    console: Console,
    data_dir: Path,
) -> None:
    """Handle /slash commands without sending to LLM."""
    from rich.markdown import Markdown
    from rich.table import Table

    parts = cmd.split(maxsplit=1)
    command = parts[0].lower()
    arg = parts[1] if len(parts) > 1 else ""

    if command == "/quit" or command == "/exit":
        console.print("[dim]Goodbye.[/dim]")
        raise SystemExit(0)

    elif command == "/scope":
        if not arg:
            console.print("[yellow]Usage: /scope <path/to/scope.yaml>[/yellow]")
            return
        with console.status(f"Loading scope from {arg}..."):
            result = agent.load_scope(arg)
        console.print(result)

    elif command == "/sessions":
        sessions = session_store.list_sessions()
        table = Table(title="Chat Sessions")
        table.add_column("ID (short)", style="cyan")
        table.add_column("Name")
        table.add_column("Model")
        table.add_column("Created")
        for s in sessions:
            table.add_row(
                s.id[:8],
                s.name,
                s.model,
                s.created_at.strftime("%Y-%m-%d %H:%M"),
            )
        console.print(table)

    elif command == "/resume":
        if not arg:
            console.print("[yellow]Usage: /resume <session-id-prefix>[/yellow]")
            return
        sessions = session_store.list_sessions()
        match = next((s for s in sessions if s.id.startswith(arg)), None)
        if match is None:
            console.print(f"[red]No session found matching '{arg}'[/red]")
            return
        loaded = session_store.load_session(match.id)
        if loaded is not None:
            agent.session = loaded
            if loaded.engagement_id:
                agent.engagement_id = loaded.engagement_id
            agent._sync_dispatcher()
            console.print(f"[green]Resumed session {match.id[:8]} — {match.name} ({len(loaded.messages)} messages)[/green]")
        else:
            console.print(f"[red]Failed to load session {match.id[:8]}[/red]")

    elif command == "/findings":
        if agent.engagement_id is None:
            console.print("[yellow]No active engagement. Load a scope first.[/yellow]")
            return
        findings = agent.store.list_findings(agent.engagement_id)
        if not findings:
            console.print("[dim]No findings yet.[/dim]")
            return
        table = Table(title=f"Findings ({len(findings)})")
        table.add_column("#", style="dim")
        table.add_column("Title")
        table.add_column("Severity", style="bold")
        table.add_column("CWEs")
        table.add_column("Status")
        sev_colors = {
            "critical": "red",
            "high": "red",
            "medium": "yellow",
            "low": "blue",
            "info": "dim",
        }
        for i, f in enumerate(findings, 1):
            sev = f.severity_guess or "-"
            color = sev_colors.get(sev, "white")
            table.add_row(
                str(i),
                f.title[:60],
                f"[{color}]{sev}[/{color}]",
                ", ".join(f.cwe_ids) or "-",
                f.status,
            )
        console.print(table)

    elif command == "/report":
        if agent.engagement_id is None:
            console.print("[yellow]No active engagement.[/yellow]")
            return
        report_path = agent.data_dir / "report.md"
        if not report_path.exists():
            console.print("[dim]No report yet. Run a full engagement first.[/dim]")
            return
        content = report_path.read_text(encoding="utf-8")
        console.print(Markdown(content[:8000]))

    elif command == "/approve-active-scan":
        console.print(
            "[bold yellow]WARNING:[/bold yellow] Active scanning sends intrusive probes "
            "(nuclei active templates, ZAP active scan) to in-scope targets.\n"
            "Only approve if you have explicit written authorization."
        )
        try:
            import prompt_toolkit
            answer = prompt_toolkit.prompt("Type 'yes' to confirm: ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            console.print("[dim]Cancelled.[/dim]")
            return
        if answer == "yes":
            agent._active_scan_approved = True
            console.print("[green]Active scanning approved for this session.[/green]")
        else:
            console.print("[dim]Active scanning NOT approved.[/dim]")

    else:
        console.print(
            f"[yellow]Unknown command: {command}[/yellow]\n"
            "[dim]Available: /scope /sessions /resume /findings /report /approve-active-scan /quit[/dim]"
        )
