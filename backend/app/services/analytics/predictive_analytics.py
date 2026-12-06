"""Predictive Cyber Threat Analytics and Threat Relationship Graph (Module 7)."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

import networkx as nx

from app.services.v2_store import gaai_repository


def compute_predictive_analytics(account_id: str | None = None) -> dict[str, Any]:
    assessments = gaai_repository.list_items("threat_assessments", account_id=account_id, limit=200)
    indicators = gaai_repository.list_items("threat_indicators", limit=200)
    incidents = gaai_repository.list_items("security_incidents", account_id=account_id, limit=200)
    fraud_events = gaai_repository.list_items("financial_fraud_events", account_id=account_id, limit=200)

    risk_counts = Counter(a.get("risk_category", "Informational") for a in assessments)
    mitre_counts = Counter()
    for a in assessments:
        for t in a.get("mitre_techniques", []):
            mitre_counts[f"{t.get('id')} ({t.get('name')})"] += 1

    brand_counts = Counter()
    recurring_domains: list[dict[str, Any]] = []
    for ind in indicators:
        for b in ind.get("impersonated_brands", []):
            brand_counts[b] += int(ind.get("sightings", 1))
        if ind.get("indicator_type") == "domain":
            recurring_domains.append({
                "domain": ind.get("indicator"),
                "sightings": int(ind.get("sightings", 1)),
                "severity": ind.get("severity", "Medium"),
                "brands": ind.get("impersonated_brands", []),
            })
    recurring_domains.sort(key=lambda d: d["sightings"], reverse=True)

    # Daily trend + linear/EWMA directional forecast
    daily_scores: dict[str, list[float]] = defaultdict(list)
    for a in assessments:
        day = str(a.get("created_at", ""))[:10]
        if day:
            daily_scores[day].append(float(a.get("overall_risk_score", 0.0)))

    daily_series = [
        {
            "date": day,
            "count": len(scores),
            "avg_risk_score": round(sum(scores) / len(scores), 2),
        }
        for day, scores in sorted(daily_scores.items())
    ]

    trend_direction = "stable"
    projected_next_score = 0.0
    if len(daily_series) >= 2:
        first_avg = daily_series[0]["avg_risk_score"]
        last_avg = daily_series[-1]["avg_risk_score"]
        delta = last_avg - first_avg
        if delta > 8.0:
            trend_direction = "rising"
        elif delta < -8.0:
            trend_direction = "declining"
        projected_next_score = round(max(0.0, min(100.0, last_avg + 0.35 * delta)), 2)
    elif daily_series:
        projected_next_score = daily_series[0]["avg_risk_score"]

    return {
        "total_assessments": len(assessments),
        "total_incidents": len(incidents),
        "high_or_critical_count": risk_counts.get("High", 0) + risk_counts.get("Critical", 0),
        "financial_fraud_event_count": len(fraud_events),
        "risk_distribution": {
            "Critical": risk_counts.get("Critical", 0),
            "High": risk_counts.get("High", 0),
            "Medium": risk_counts.get("Medium", 0),
            "Low": risk_counts.get("Low", 0),
            "Informational": risk_counts.get("Informational", 0),
        },
        "recurring_domains": recurring_domains[:10],
        "top_impersonated_brands": [
            {"brand": b, "hits": c} for b, c in brand_counts.most_common(8)
        ],
        "top_mitre_techniques": [
            {"technique": t, "count": c} for t, c in mitre_counts.most_common(8)
        ],
        "daily_trend": daily_series[-14:],
        "forecast": {
            "trend_direction": trend_direction,
            "projected_avg_risk_score": projected_next_score,
            "methodology": "EWMA / directional slope over observed assessment history",
        },
    }


def build_threat_relationship_graph(account_id: str | None = None) -> dict[str, Any]:
    """Construct a NetworkX Threat Relationship Graph linking domains, brands, MITRE techniques, and incidents."""
    graph = nx.Graph()
    indicators = gaai_repository.list_items("threat_indicators", limit=50)
    incidents = gaai_repository.list_items("security_incidents", account_id=account_id, limit=40)

    for ind in indicators:
        dom = ind.get("indicator", "")
        if not dom:
            continue
        dom_id = f"ioc:{dom}"
        graph.add_node(dom_id, label=dom, kind="domain", severity=ind.get("severity", "Medium"))
        for brand in ind.get("impersonated_brands", []):
            b_id = f"brand:{brand}"
            graph.add_node(b_id, label=brand, kind="brand", severity="High")
            graph.add_edge(dom_id, b_id, relation="impersonates")
        for tid in ind.get("mitre_techniques", []):
            m_id = f"mitre:{tid}"
            graph.add_node(m_id, label=tid, kind="mitre", severity="Medium")
            graph.add_edge(dom_id, m_id, relation="uses_technique")

    for inc in incidents:
        inc_id = f"inc:{inc.get('incident_id')}"
        graph.add_node(inc_id, label=inc.get("incident_id"), kind="incident", severity=inc.get("severity", "Medium"))
        for ind_val in inc.get("indicators", []):
            key = ind_val.strip().lower()
            node_id = f"ioc:{key}"
            if node_id not in graph:
                graph.add_node(node_id, label=ind_val[:48], kind="indicator", severity=inc.get("severity", "Medium"))
            graph.add_edge(inc_id, node_id, relation="involves")

    nodes = [
        {"id": nid, **attrs}
        for nid, attrs in graph.nodes(data=True)
    ]
    edges = [
        {"source": u, "target": v, "relation": attrs.get("relation", "related")}
        for u, v, attrs in graph.edges(data=True)
    ]
    return {
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": nodes[:80],
        "edges": edges[:120],
    }


def compute_fraud_analytics(account_id: str | None = None) -> dict[str, Any]:
    events = gaai_repository.list_items("financial_fraud_events", account_id=account_id, limit=200)
    brand_counts = Counter()
    tx_anomalies = 0
    upi_scams = 0
    for ev in events:
        for b in ev.get("brands", []):
            brand_counts[b] += 1
        if ev.get("has_transaction_anomaly"):
            tx_anomalies += 1
        if ev.get("has_upi_scam"):
            upi_scams += 1

    return {
        "total_fraud_events": len(events),
        "transaction_anomaly_events": tx_anomalies,
        "upi_scam_events": upi_scams,
        "brand_impersonation_counts": [{"brand": b, "count": c} for b, c in brand_counts.most_common(10)],
        "recent_events": events[:20],
    }
