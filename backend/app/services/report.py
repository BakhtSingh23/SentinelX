"""Incident report as a PDF.

Everything in the report comes from stored rows: the incident, its alerts, the
merged timeline, the risk breakdown, the evidence artifacts and their hashes, and
the playbook. Nothing is composed from the model's imagination or from a template
of plausible-sounding findings.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.tables import EvidenceArtifact, Incident, IncidentNote, PlaybookItem
from app.services import incident_service as svc
from app.services.correlation import STAGE_LABELS

INK = colors.HexColor("#0f172a")
MUTED = colors.HexColor("#475569")
ACCENT = colors.HexColor("#0891b2")
RULE = colors.HexColor("#cbd5e1")
PANEL = colors.HexColor("#f1f5f9")
SEVERITY_COLOR = {
    "critical": colors.HexColor("#be123c"),
    "high": colors.HexColor("#c2410c"),
    "medium": colors.HexColor("#a16207"),
    "low": colors.HexColor("#0369a1"),
}


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "title", parent=base["Title"], fontName="Helvetica-Bold", fontSize=19,
            leading=23, textColor=INK, alignment=TA_LEFT, spaceAfter=2,
        ),
        "subtitle": ParagraphStyle(
            "subtitle", parent=base["Normal"], fontName="Helvetica", fontSize=9.5,
            textColor=MUTED, leading=13,
        ),
        "h2": ParagraphStyle(
            "h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=11.5,
            textColor=INK, spaceBefore=14, spaceAfter=5,
        ),
        "body": ParagraphStyle(
            "body", parent=base["Normal"], fontName="Helvetica", fontSize=9,
            leading=13, textColor=INK,
        ),
        "small": ParagraphStyle(
            "small", parent=base["Normal"], fontName="Helvetica", fontSize=8,
            leading=11, textColor=MUTED,
        ),
        "mono": ParagraphStyle(
            "mono", parent=base["Normal"], fontName="Courier", fontSize=7.6,
            leading=10, textColor=INK,
        ),
    }


def _table(rows: list[list[str]], widths: list[float], styles: dict, header: bool = True) -> Table:
    table = Table(rows, colWidths=widths, hAlign="LEFT")
    commands = [
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("TEXTCOLOR", (0, 0), (-1, -1), INK),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]
    if header:
        commands += [
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 7.4),
            ("TEXTCOLOR", (0, 0), (-1, 0), MUTED),
            ("LINEBELOW", (0, 0), (-1, 0), 0.8, INK),
        ]
    table.setStyle(TableStyle(commands))
    return table


def _fmt(dt: datetime | None) -> str:
    if dt is None:
        return "-"
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def build_report(
    db: Session,
    incident: Incident,
    settings: Settings,
    analyst: str,
) -> tuple[Path, str]:
    """Render the PDF and return (path, sha256)."""
    styles = _styles()
    out_dir = Path(settings.evidence_dir) / str(incident.id)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"report_{incident.id}.pdf"

    doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"SentinelX incident report {incident.id}",
        author="SentinelX",
    )

    story: list = []
    generated = datetime.now(timezone.utc)

    story.append(Paragraph("SentinelX incident report", styles["title"]))
    story.append(
        Paragraph(
            f"Case {incident.id} &nbsp;·&nbsp; generated {_fmt(generated)} by {analyst} "
            f"&nbsp;·&nbsp; internal / lab",
            styles["subtitle"],
        )
    )
    story.append(Spacer(1, 8))

    # --- Summary -------------------------------------------------------------
    severity = incident.severity.value
    summary_rows = [
        ["Field", "Value"],
        ["Title", incident.title],
        ["Status", incident.status.value.replace("_", " ")],
        ["Severity", severity.upper()],
        ["Risk score", f"{incident.risk_score:.1f} / 100"],
        ["Attacker", str(incident.primary_src_ip) if incident.primary_src_ip else "unknown"],
        ["Target", str(incident.primary_dst_ip) if incident.primary_dst_ip else "unknown"],
        ["First seen", _fmt(incident.first_seen)],
        ["Last seen", _fmt(incident.last_seen)],
        [
            "Attack stages",
            ", ".join(STAGE_LABELS.get(stage, stage) for stage in (incident.attack_stages or [])) or "none",
        ],
        ["ATT&CK techniques", ", ".join(incident.mitre_techniques or []) or "none mapped"],
    ]
    summary = _table(
        [[Paragraph(str(cell), styles["body"]) for cell in row] for row in summary_rows],
        [34 * mm, 140 * mm],
        styles,
    )
    summary.setStyle(
        TableStyle([("BACKGROUND", (0, 1), (0, -1), PANEL), ("VALIGN", (0, 0), (-1, -1), "TOP")])
    )
    story.append(summary)

    # --- Risk breakdown ------------------------------------------------------
    breakdown = (incident.risk_breakdown or {}).get("components", {})
    if breakdown:
        story.append(Paragraph("Risk score breakdown", styles["h2"]))
        rows = [["Component", "Raw (0-100)", "Weight", "Contribution"]]
        for name, component in breakdown.items():
            rows.append(
                [
                    name.replace("_", " "),
                    f"{component.get('raw', 0):.1f}",
                    f"{component.get('weight', 0):.2f}",
                    f"{component.get('contribution', 0):.2f}",
                ]
            )
        rows.append(
            ["Total", "", "", f"{(incident.risk_breakdown or {}).get('total', incident.risk_score):.1f}"]
        )
        table = _table([[Paragraph(cell, styles["body"]) for cell in row] for row in rows],
                       [60 * mm, 32 * mm, 26 * mm, 30 * mm], styles)
        table.setStyle(TableStyle([("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold")]))
        story.append(table)
        story.append(
            Paragraph(
                "The score is a weighted sum of severity, confidence, asset criticality, threat "
                "intelligence and kill-chain progression. It ranks work; it is not a probability "
                "of compromise.",
                styles["small"],
            )
        )

    # --- Timeline ------------------------------------------------------------
    story.append(Paragraph("Timeline", styles["h2"]))
    timeline = svc.build_timeline(db, incident)
    if not timeline:
        story.append(Paragraph("No timeline entries were recorded for this case.", styles["body"]))
    else:
        rows = [["Time (UTC)", "Kind", "Event", "Detail"]]
        for entry in timeline[:40]:
            detail = entry.get("detail")
            if isinstance(detail, dict):
                detail = ", ".join(f"{k}={v}" for k, v in list(detail.items())[:3])
            rows.append(
                [
                    entry["ts"].astimezone(timezone.utc).strftime("%H:%M:%S"),
                    str(entry["kind"]),
                    str(entry["title"])[:60],
                    str(detail or "")[:90],
                ]
            )
        story.append(
            _table(
                [[Paragraph(str(cell), styles["body"]) for cell in row] for row in rows],
                [20 * mm, 16 * mm, 62 * mm, 76 * mm],
                styles,
            )
        )

    # --- Detections ----------------------------------------------------------
    story.append(Paragraph("Detections", styles["h2"]))
    alerts = svc._linked_alerts(db, incident.id)
    if not alerts:
        story.append(Paragraph("No alerts are linked to this case.", styles["body"]))
    else:
        rows = [["Engine", "Detection", "Severity", "Confidence", "Path", "ATT&CK"]]
        for alert in alerts:
            rows.append(
                [
                    alert.engine.value,
                    alert.rule_name[:42],
                    alert.severity.value,
                    f"{alert.confidence:.2f}",
                    f"{alert.src_ip or '*'} -> {alert.dst_ip or '*'}"
                    + (f":{alert.dst_port}" if alert.dst_port else ""),
                    alert.mitre_technique or "-",
                ]
            )
        table = _table(
            [[Paragraph(str(cell), styles["body"]) for cell in row] for row in rows],
            [16 * mm, 56 * mm, 18 * mm, 18 * mm, 46 * mm, 20 * mm],
            styles,
        )
        story.append(table)

    # --- Evidence ------------------------------------------------------------
    story.append(Paragraph("Evidence", styles["h2"]))
    artifacts = list(
        db.scalars(select(EvidenceArtifact).where(EvidenceArtifact.incident_id == incident.id)).all()
    )
    if not artifacts:
        story.append(
            Paragraph(
                "No evidence artifacts have been collected for this case yet. Open the incident "
                "and collect evidence to produce a PCAP slice and a Zeek record export.",
                styles["body"],
            )
        )
    else:
        rows = [["Artifact", "Size", "SHA-256"]]
        for artifact in artifacts:
            rows.append(
                [
                    f"{artifact.artifact_type.value} / {Path(artifact.file_path).name}",
                    f"{artifact.size_bytes:,} B",
                    artifact.sha256,
                ]
            )
        story.append(
            _table(
                [[Paragraph(str(cell), styles["mono"] if index == 2 else styles["body"]) for index, cell in enumerate(row)]
                 for row in rows],
                [62 * mm, 20 * mm, 92 * mm],
                styles,
            )
        )
        story.append(
            Paragraph(
                "Each hash is the SHA-256 of the stored file at collection time. Recompute it "
                "over the file to confirm the evidence has not changed.",
                styles["small"],
            )
        )

    # --- Actions and recommendations ----------------------------------------
    story.append(Paragraph("Playbook and actions taken", styles["h2"]))
    playbook = list(
        db.scalars(
            select(PlaybookItem)
            .where(PlaybookItem.incident_id == incident.id)
            .order_by(PlaybookItem.step_order.asc())
        ).all()
    )
    if not playbook:
        story.append(Paragraph("No playbook steps were materialised for this case.", styles["body"]))
    else:
        rows = [["Stage", "Step", "Done"]]
        for item in playbook:
            rows.append(
                [
                    STAGE_LABELS.get(item.category, item.category),
                    item.title[:70],
                    "yes" if item.completed else "no",
                ]
            )
        story.append(
            _table(
                [[Paragraph(str(cell), styles["body"]) for cell in row] for row in rows],
                [34 * mm, 124 * mm, 16 * mm],
                styles,
            )
        )

    notes = list(
        db.scalars(
            select(IncidentNote)
            .where(IncidentNote.incident_id == incident.id)
            .order_by(IncidentNote.created_at.asc())
        ).all()
    )
    if notes:
        story.append(Paragraph("Analyst notes", styles["h2"]))
        for note in notes:
            story.append(
                Paragraph(
                    f"<b>{_fmt(note.created_at)}</b> &nbsp; {note.body}",
                    styles["body"],
                )
            )

    story.append(Paragraph("Recommendations", styles["h2"]))
    recommendations = []
    if incident.attack_stages:
        recommendations.append(
            "Contain the source address at the lab responder and confirm the rule that blocked it, "
            "if an approved block was requested for this case."
        )
        if "access" in incident.attack_stages:
            recommendations.append(
                "Rotate the credential used in the successful authentication and review every "
                "session from the source address after the first success."
            )
        if "c2" in incident.attack_stages:
            recommendations.append(
                "Treat the target host as compromised: enumerate persistence, and check for the "
                "same beacon interval from other internal hosts."
            )
        if "exfil" in incident.attack_stages:
            recommendations.append(
                "Quantify what left the network from the flow records, and check whether the "
                "destination appears in any other incident."
            )
    recommendations.append(
        "If this case is a false positive, add the host or rule to the allowlist with a reason so "
        "the same alert does not return, and record the decision in the notes."
    )
    for recommendation in recommendations:
        story.append(Paragraph(f"• {recommendation}", styles["body"]))

    story.append(Spacer(1, 10))
    story.append(
        Paragraph(
            f"Report generated by SentinelX from stored pipeline rows only. Case {incident.id}, "
            f"risk {incident.risk_score:.1f}, {len(alerts)} linked alerts, {len(artifacts)} evidence "
            f"artifact(s).",
            styles["small"],
        )
    )

    doc.build(story)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return path, digest
