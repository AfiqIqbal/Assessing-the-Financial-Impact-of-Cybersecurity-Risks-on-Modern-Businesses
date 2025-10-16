import os
from typing import Dict, Any, List, Optional

try:
    import google.generativeai as genai
except Exception:  # pragma: no cover
    genai = None  # type: ignore


def _format_findings_for_prompt(mapped: Dict[str, Any]) -> str:
    lines: List[str] = []
    summary = mapped.get("summary", {})
    lines.append(f"Total issues: {summary.get('issues', 0)} | Overall score: {summary.get('overall_score', 0)}")
    by_cat = summary.get("by_category", {}) or {}
    if by_cat:
        lines.append("By category:")
        for cat, stats in by_cat.items():
            lines.append(f"- {cat}: count={stats.get('count', 0)}, score={stats.get('score', 0)}")
    items = mapped.get("items", [])
    top = mapped.get("top_risks", []) or items[:5]
    if top:
        lines.append("Top items:")
        for it in top[:5]:
            loc = f"{it['source'].get('filename')}:{it['source'].get('line_number')}"
            lines.append(
                f"- [{it.get('severity')}] {it.get('category')} | {it.get('title')} | score={it.get('score')} | loss≈{it.get('expected_loss', 0)} | {loc}"
            )
    return "\n".join(lines)


def summarize_findings(mapped: Dict[str, Any], objectives_text: Optional[str] = None, currency_symbol: str = "$") -> str:
    """
    Use Gemini to generate an executive summary aligned to project objectives.
    Requires environment variable GEMINI_API_KEY to be set prior to call.
    """
    if genai is None:
        return "LLM package not installed. Skipping summary."

    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return "Gemini API key not provided. Set GEMINI_API_KEY environment variable or Streamlit secret."

    genai.configure(api_key=api_key)
    model = genai.GenerativeModel("gemini-1.5-flash")

    prompt = f"""
    You are an assistant generating board-ready executive summaries that translate technical repository findings into business risks.

    Objectives (guidance):
    {objectives_text or 'Translate technical risks to business impact, integrate multi-source analysis, quantify financial impact, and guide executive decisions.'}

    Findings (structured digest):
    { _format_findings_for_prompt(mapped) }

    Requirements:
    - Start with a 2-3 sentence high-level summary.
    - Provide a short bullet list of Top Risks with category, severity, and business impact phrased for executives.
    - Include quantified estimates when available: Total Expected Loss and 30-day Cost of Delay; include currency symbol {currency_symbol}.
    - Conclude with 3 prioritized, time-bound recommendations.
    - Keep it under 180 words.
    """

    try:
        resp = model.generate_content(prompt)
        return resp.text.strip() if hasattr(resp, "text") and resp.text else ""
    except Exception as e:
        return f"Error generating summary: {e}"
