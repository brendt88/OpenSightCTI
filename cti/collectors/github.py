"""GitHub IOC repository watcher (see cti/github.py)."""
from .. import github
from ..net import redact, SourceRateLimited
from .base import Collector, register


@register
class GitHubReposCollector(Collector):
    name = "github_repos"
    label = "GitHub IOC repositories"
    description = ("Vendor repositories that publish indicators (ESET, Talos, Unit 42, Sophos...), managed on the "
                   "Sources page. New or changed files are stored and every indicator becomes a 'report' sighting. "
                   "Works without a key (60 API calls/hour); GITHUB_TOKEN raises that to 5,000.")
    interval_seconds = 60 * 60
    max_run_seconds = 300

    def on_manual_run(self):
        github.mark_all_due()

    def due_ids(self):
        return {s["id"] for s in github.due_repos()}

    def run(self, ctx):
        github.ensure_seeded()
        repos = github.due_repos()
        if not repos:
            return "No repositories due"
        checked = failed = commits = files = iocs = waiting = 0
        quota_note = None
        for r in ctx.each(repos):
            if quota_note or not ctx.time_left():
                waiting += 1
                github.mark_due(r["id"])
                ctx.postpone()
                continue
            try:
                stats = github.check_repo(r, ctx)
            except (github.GitHubQuotaLow, SourceRateLimited) as exc:
                quota_note = str(exc)
                waiting += 1
                github.mark_due(r["id"])
                ctx.postpone()
                continue
            except Exception as exc:
                failed += 1
                github.mark_error(r, redact(f"{type(exc).__name__}: {exc}"))
                continue
            checked += 1
            commits += stats["commits"]
            files += stats["files"]
            iocs += stats["iocs"]
            waiting += stats["backlog"]
        if failed and not checked and not quota_note:
            raise RuntimeError(f"All {failed} due repositories failed (network down?). See the Sources page.")
        parts = [f"{checked} repo(s) checked", f"{commits} new commit(s)", f"{files} file(s)", f"{iocs} indicator(s)"]
        if failed:
            parts.append(f"{failed} failed")
        if waiting:
            parts.append(f"{waiting} waiting for the next run")
        if quota_note:
            parts.append(quota_note)
        return ", ".join(parts)
