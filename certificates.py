from html import escape
from io import BytesIO

import qrcode
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer


def generate_certificate(asset, verification_url):
    output = BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=22 * mm,
        leftMargin=22 * mm,
        topMargin=22 * mm,
        bottomMargin=22 * mm,
        title="IP Proof of Registration",
    )
    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    story = [
        Paragraph("IP Proof of Registration", styles["Title"]),
        Spacer(1, 12 * mm),
        Paragraph(f"<b>Title:</b> {escape(asset['title'])}", body),
        Paragraph(f"<b>SHA-256:</b> {escape(asset['sha256'])}", body),
        Paragraph(f"<b>Original timestamp:</b> {escape(asset['created_at'])}", body),
        Paragraph(f"<b>Block index:</b> {asset['registration_block_index']}", body),
        Paragraph(
            "<b>Current owner public key:</b><br/>"
            + escape(asset["current_owner_public_key"]).replace("\n", "<br/>"),
            body,
        ),
        Spacer(1, 8 * mm),
    ]
    qr = qrcode.make(verification_url)
    qr_buffer = BytesIO()
    qr.save(qr_buffer, format="PNG")
    qr_buffer.seek(0)
    story.extend(
        [
            Paragraph("Scan to verify this registration", body),
            Spacer(1, 3 * mm),
            Image(qr_buffer, width=42 * mm, height=42 * mm),
        ]
    )
    document.build(story)
    output.seek(0)
    return output
