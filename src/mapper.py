import json
from pathlib import Path
from typing import Dict, Any, List

SEVERITY_SCORES = {
    'LOW': 1,
    'MEDIUM': 3,
    'HIGH': 5,
    'CRITICAL': 8,
}

# Optional category multipliers to influence prioritization
CATEGORY_WEIGHTS = {
    'revenue_exposure': 1.3,
    'compliance_penalty': 1.25,
    'operational_disruption': 1.2,
    'reputational_damage': 1.15,
    'technical_debt': 1.0,
}

# Financial model parameters (simple MVP)
LIKELIHOOD = {
    'LOW': 0.1,
    'MEDIUM': 0.3,
    'HIGH': 0.6,
    'CRITICAL': 0.9,
}

BASE_IMPACT = {
    'revenue_exposure': 50000.0,
    'compliance_penalty': 40000.0,
    'operational_disruption': 30000.0,
    'reputational_damage': 25000.0,
    'technical_debt': 10000.0,
}

def compute_financials(category: str, severity: str, base_score: int, weight: float) -> dict:
    sev_factor = LIKELIHOOD.get(severity, 0.1)
    impact_base = BASE_IMPACT.get(category, 10000.0)
    # Scale by severity and category weight
    expected_loss = impact_base * sev_factor * weight
    cod_30d = expected_loss * 0.25  # simplistic cost of delay for 30 days
    return {
        'expected_loss': round(expected_loss, 2),
        'cost_of_delay_30d': round(cod_30d, 2),
    }


def load_mapping(mapping_path: str) -> Dict[str, Any]:
    path = Path(mapping_path)
    if not path.exists():
        raise FileNotFoundError(f"Risk mapping file not found: {mapping_path}")
    with path.open('r', encoding='utf-8') as f:
        return json.load(f)


def map_issues_to_risks(issues: List[Dict[str, Any]], mapping: Dict[str, Any]) -> Dict[str, Any]:
    """
    Map Bandit issues to business risks using mapping rules.

    Mapping format example (risk_mapping.json):
    {
      "rules": [
        {
          "match": {"test_id": "B608"},
          "risk": {
            "category": "revenue_exposure",
            "title": "SQL Injection Risk",
            "impact": "Potential data exfiltration -> revenue impact",
            "timeline": "Immediate"
          }
        }
      ]
    }
    """
    rules = mapping.get('rules', [])

    mapped: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}

    for issue in issues:
        applied = False
        for rule in rules:
            match = rule.get('match', {})
            if all(str(issue.get(k)) == str(v) for k, v in match.items()):
                risk_def = rule.get('risk', {})
                severity = str(issue.get('severity', 'LOW')).upper()
                base = SEVERITY_SCORES.get(severity, 1)
                cat_name = risk_def.get('category', 'uncategorized')
                weight = CATEGORY_WEIGHTS.get(cat_name, 1.0)
                score = round(base * weight, 2)
                entry = {
                    'category': cat_name,
                    'title': risk_def.get('title', 'Technical risk'),
                    'impact': risk_def.get('impact', 'Potential business impact'),
                    'timeline': risk_def.get('timeline', 'Next 90 days'),
                    'severity': severity,
                    'score': score,
                    'base_score': base,
                    'weight': weight,
                    'source': issue,
                }
                fin = compute_financials(cat_name, severity, base, weight)
                entry.update(fin)
                mapped.append(entry)
                cat = entry['category']
                if cat not in summary:
                    summary[cat] = {'count': 0, 'score': 0.0, 'expected_loss': 0.0, 'cost_of_delay_30d': 0.0}
                summary[cat]['count'] += 1
                summary[cat]['score'] += score
                summary[cat]['expected_loss'] += fin['expected_loss']
                summary[cat]['cost_of_delay_30d'] += fin['cost_of_delay_30d']
                applied = True
        if not applied:
            # fallback mapping by severity
            severity = str(issue.get('severity', 'LOW')).upper()
            base = SEVERITY_SCORES.get(severity, 1)
            weight = CATEGORY_WEIGHTS.get('technical_debt', 1.0)
            score = round(base * weight, 2)
            entry = {
                'category': 'technical_debt',
                'title': f"Unmapped issue {issue.get('test_id')}",
                'impact': 'Potential operational and reputational impact if unaddressed',
                'timeline': 'Within 90 days',
                'severity': severity,
                'score': score,
                'base_score': base,
                'weight': weight,
                'source': issue,
            }
            fin = compute_financials('technical_debt', severity, base, weight)
            entry.update(fin)
            mapped.append(entry)
            cat = entry['category']
            if cat not in summary:
                summary[cat] = {'count': 0, 'score': 0.0, 'expected_loss': 0.0, 'cost_of_delay_30d': 0.0}
            summary[cat]['count'] += 1
            summary[cat]['score'] += score
            summary[cat]['expected_loss'] += fin['expected_loss']
            summary[cat]['cost_of_delay_30d'] += fin['cost_of_delay_30d']

    # Sort items by score desc, then severity
    mapped_sorted = sorted(
        mapped,
        key=lambda x: (x.get('score', 0), SEVERITY_SCORES.get(x.get('severity', 'LOW'), 0)),
        reverse=True,
    )

    # Top risks (first 5)
    top_risks = mapped_sorted[:5]

    total = {
        'issues': len(issues),
        'mapped': len(mapped_sorted),
        'by_category': summary,
        'overall_score': round(sum(v['score'] for v in summary.values()), 2),
        'total_expected_loss': round(sum(v['expected_loss'] for v in summary.values()), 2),
        'total_cost_of_delay_30d': round(sum(v['cost_of_delay_30d'] for v in summary.values()), 2),
    }
    return {'items': mapped_sorted, 'top_risks': top_risks, 'summary': total}
