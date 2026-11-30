from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle
from reportlab.lib.units import mm

def generate_incident_report(alerts,output_path,source_name="Traffic analysis"):
    p=Path(output_path); p.parent.mkdir(parents=True,exist_ok=True)
    doc=SimpleDocTemplate(str(p),pagesize=A4,rightMargin=12*mm,leftMargin=12*mm,topMargin=15*mm,bottomMargin=15*mm)
    styles=getSampleStyleSheet()
    story=[Paragraph("NetSentinel – Incident Report",styles["Title"]),
           Paragraph(f"Source: {source_name} | Incidents: {len(alerts)}",styles["Normal"]),Spacer(1,10)]
    data=[["Timestamp","Rule","Severity","Source IP","Destination IP","Evidence"]]
    for a in alerts:
        data.append([str(a.get("timestamp",""))[:19],str(a.get("rule_id","")),
          str(a.get("severity","")),str(a.get("source_ip","")),str(a.get("destination_ip","")),
          str(a.get("evidence",""))[:160]])
    t=Table(data,repeatRows=1,colWidths=[29*mm,24*mm,17*mm,27*mm,27*mm,48*mm])
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#203047")),
      ("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),
      ("FONTSIZE",(0,0),(-1,-1),6.5),("VALIGN",(0,0),(-1,-1),"TOP"),
      ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,colors.HexColor("#eef2f6")])]))
    story.extend([t,Spacer(1,8),Paragraph("Alerts are heuristic indicators and require analyst validation; they do not independently establish malicious intent.",styles["Italic"])])
    doc.build(story); return p
