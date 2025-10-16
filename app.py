import io
import os
import re
import shutil
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Optional, List

import requests
import streamlit as st

from src.analyzer import gather_issues
from src.mapper import load_mapping, map_issues_to_risks
from src.report import render_report
from src.summarizer import summarize_findings

APP_TITLE = "Assessing the Financial Impact of Cybersecurity Risks on Modern Businesses"
MAX_ZIP_SIZE_MB = 25  # Prevent very large uploads in MVP
GITHUB_TIMEOUT = 25   # seconds per request


def human_size(num_bytes: int) -> str:
    for unit in ["B", "KB", "MB", "GB"]:
        if num_bytes < 1024.0:
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.1f} TB"


def valid_github_url(url: str) -> bool:
    return re.match(r"^https?://github\.com/[^/]+/[^/]+/?$", url.strip()) is not None


def parse_github_parts(url: str) -> Optional[tuple]:
    try:
        parts = url.strip('/').split('/')
        user, repo = parts[-2], parts[-1]
        return user, repo
    except Exception:
        return None


def github_get_default_branch(user: str, repo: str) -> Optional[str]:
    try:
        resp = requests.get(
            f"https://api.github.com/repos/{user}/{repo}", timeout=GITHUB_TIMEOUT
        )
        if resp.status_code == 200:
            return resp.json().get("default_branch")
    except Exception:
        pass
    return None


def github_get_first_tag(user: str, repo: str) -> Optional[str]:
    try:
        resp = requests.get(
            f"https://api.github.com/repos/{user}/{repo}/tags",
            timeout=GITHUB_TIMEOUT,
        )
        if resp.status_code == 200:
            tags = resp.json()
            if isinstance(tags, list) and tags:
                return tags[0].get("name")
    except Exception:
        pass
    return None


def download_github_zip(repo_url: str, dest_dir: str) -> Optional[str]:
    """
    Download a GitHub repository as ZIP using default branch; fall back to main/master or first tag.
    Returns extracted directory path or None if failed.
    """
    if not valid_github_url(repo_url):
        return None
    parts = parse_github_parts(repo_url)
    if not parts:
        return None
    user, repo = parts

    candidates: List[str] = []
    # Try API default branch first
    default_branch = github_get_default_branch(user, repo)
    if default_branch:
        candidates.append(f"https://github.com/{user}/{repo}/archive/refs/heads/{default_branch}.zip")
    # Common fallbacks
    candidates.extend([
        f"https://github.com/{user}/{repo}/archive/refs/heads/main.zip",
        f"https://github.com/{user}/{repo}/archive/refs/heads/master.zip",
    ])
    # Tag fallback
    tag = github_get_first_tag(user, repo)
    if tag:
        candidates.append(f"https://github.com/{user}/{repo}/archive/refs/tags/{tag}.zip")

    for zip_url in candidates:
        try:
            r = requests.get(zip_url, timeout=GITHUB_TIMEOUT)
            if r.status_code == 200 and r.content:
                with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
                    zf.extractall(Path(dest_dir))
                    # Heuristic: find the top-level extracted folder
                    dirs = [p for p in Path(dest_dir).iterdir() if p.is_dir()]
                    if dirs:
                        return str(dirs[0])
        except Exception:
            continue
    return None


def main():
    st.set_page_config(page_title=APP_TITLE, layout="wide")
    st.title(APP_TITLE)
    st.caption("Analyze a Python repo with Bandit, map findings to business risks, and generate an HTML report.")

    with st.sidebar:
        st.header("Input")
        repo_url = st.text_input("GitHub Repo URL (public)", placeholder="https://github.com/user/repo")
        uploaded_zip = st.file_uploader("Or upload repository ZIP", type=["zip"])
        st.caption(f"Max ZIP size: {MAX_ZIP_SIZE_MB} MB. GitHub downloads timeout after {GITHUB_TIMEOUT}s.")

        st.subheader("Analyzers")
        use_bandit = st.checkbox("Bandit (security)", value=True)
        use_pip_audit = st.checkbox("pip-audit (dependencies)", value=True)
        use_pylint = st.checkbox("Pylint (quality)", value=True)
        run_button = st.button("Run Analysis")

        st.divider()
        st.subheader("AI Summary (Gemini)")
        gemini_key = st.text_input("Gemini API Key", value="", type="password", help="Key is used only in this session and not saved.")
        currency = st.selectbox("Currency symbol", options=["$", "₹", "€", "£"], index=0)

        st.subheader("Audience Mode")
        audience = st.selectbox("Who is this for?", options=["Executive (non-technical)", "Technical"], index=0)

        st.divider()
        st.subheader("Past Reports")
        # List saved reports
        reports_root = Path("reports")
        report_files: List[Path] = []
        if reports_root.exists():
            report_files = sorted(reports_root.glob("**/*.html"), key=lambda p: p.stat().st_mtime, reverse=True)
        labels = [f"{p.parent.name} / {p.name}" for p in report_files]
        selected = st.selectbox("Open a saved report", options=["-"] + labels, index=0)
        if selected and selected != "-":
            idx = labels.index(selected)
            chosen = report_files[idx]
            try:
                html = chosen.read_text(encoding="utf-8")
                st.components.v1.html(html, height=600, scrolling=True)
                st.download_button(
                    label=f"Download {chosen.name}", data=html.encode("utf-8"), file_name=chosen.name, mime="text/html"
                )
            except Exception as e:
                st.warning(f"Failed to open saved report: {e}")

    col1, col2 = st.columns([2, 1])
    with col1:
        st.subheader("Status")
        status = st.empty()
        output_html_holder = st.empty()
    with col2:
        st.subheader("Report Download")
        download_slot = st.empty()

    if run_button:
        tmpdir = tempfile.mkdtemp(prefix="repo_analyze_")
        repo_path = None
        try:
            if uploaded_zip is not None:
                # Size check
                size = getattr(uploaded_zip, "size", None)
                if size is None:
                    try:
                        size = uploaded_zip.getbuffer().nbytes
                    except Exception:
                        size = None
                if size is not None and size > MAX_ZIP_SIZE_MB * 1024 * 1024:
                    status.error(f"Uploaded ZIP is too large (\n{human_size(size)}). Max allowed is {MAX_ZIP_SIZE_MB} MB.")
                    return
                status.info("Extracting uploaded ZIP...")
                zf = zipfile.ZipFile(uploaded_zip)
                zf.extractall(tmpdir)
                # Assume there's one top-level directory
                entries = [p for p in Path(tmpdir).iterdir() if p.is_dir()]
                repo_path = str(entries[0]) if entries else tmpdir
            elif repo_url:
                if not valid_github_url(repo_url):
                    status.error("Invalid GitHub URL. Expected format: https://github.com/<user>/<repo>")
                    return
                status.info("Downloading GitHub ZIP (with branch/tag fallback)...")
                repo_path = download_github_zip(repo_url, tmpdir)
                if not repo_path:
                    status.error("Failed to download repository. Try uploading a ZIP or verify the URL/branch.")
                    return
            else:
                status.warning("Provide a GitHub URL or upload a ZIP.")
                return

            status.info("Running analyzers (this may take a moment)...")
            issues = gather_issues(repo_path, use_bandit=use_bandit, use_pip_audit=use_pip_audit, use_pylint=use_pylint)
            status.success(f"Analysis completed. Found {len(issues)} total findings.")

            mapping = load_mapping("risk_mapping.json")
            mapped = map_issues_to_risks(issues, mapping)

            # Persist under project /reports with timestamp
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            short = "uploaded_zip" if uploaded_zip is not None else (parse_github_parts(repo_url)[1] if repo_url else "repo")
            report_dir = Path("reports") / f"{ts}_{short}"
            report_dir.mkdir(parents=True, exist_ok=True)
            report_path = report_dir / "risk_report.html"

            # Optional: generate AI executive summary using Gemini if API key provided
            objectives_text = None
            obj_path = Path("Objectives of the Project_ Repository to Business Risk Translation Platform.txt")
            if obj_path.exists():
                try:
                    objectives_text = obj_path.read_text(encoding="utf-8")
                except Exception:
                    objectives_text = None
            # Set env var for summarizer just for this call
            import os as _os
            if gemini_key:
                _os.environ["GEMINI_API_KEY"] = gemini_key
            ai_summary = None
            if gemini_key:
                ai_summary = summarize_findings(mapped, objectives_text=objectives_text, currency_symbol=currency)

            data = {
                'summary': mapped['summary'],
                'items': mapped['items'],
                'top_risks': mapped.get('top_risks', []),
                'llm_summary': ai_summary or "",
                'currency': currency,
                'audience': 'executive' if audience.startswith('Executive') else 'technical'
            }
            html_path = render_report(data, str(report_path))

            with open(html_path, 'rb') as f:
                html_bytes = f.read()
            output_html_holder.markdown("### Preview (open in browser for best experience)")
            st.components.v1.html(html_bytes.decode('utf-8'), height=600, scrolling=True)

            download_slot.download_button(
                label="Download HTML Report",
                data=html_bytes,
                file_name="risk_report.html",
                mime="text/html"
            )

            st.success(f"Saved report to {report_path}")
        except Exception as e:
            status.error(f"Error: {e}")
        finally:
            # Clean up temp directory when the Streamlit session ends. For now, we keep for debug.
            pass


if __name__ == "__main__":
    main()
