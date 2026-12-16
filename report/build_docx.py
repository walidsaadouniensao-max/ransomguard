"""Build the editable member C report from member-c.md.

Uses the optional system python-docx package; this is a report tool, not a runtime
dependency of RansomGuard.
"""
from pathlib import Path
import re

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "member-c.md"
OUTPUT = ROOT / "member-c.docx"


def plain(text: str) -> str:
    text = re.sub(r"\[([^]]+)\]\(([^)]+)\)", r"\1 (\2)", text)
    return text.replace("**", "").replace("`", "").replace("*", "")


def main() -> None:
    document = Document()
    section = document.sections[0]
    section.top_margin = Inches(0.7)
    section.bottom_margin = Inches(0.7)
    section.left_margin = Inches(0.8)
    section.right_margin = Inches(0.8)
    normal = document.styles["Normal"]
    normal.font.name = "Liberation Sans"
    normal.font.size = Pt(10)
    normal.font.color.rgb = RGBColor(35, 45, 55)
    for name, size in (("Title", 22), ("Heading 1", 16), ("Heading 2", 13), ("Heading 3", 11)):
        style = document.styles[name]
        style.font.name = "Liberation Sans"
        style.font.size = Pt(size)
        style.font.color.rgb = RGBColor(31, 78, 121)

    header = section.header.paragraphs[0]
    header.text = "RansomGuard — rapport de projet"
    header.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    for run in header.runs:
        run.font.size = Pt(8)
        run.font.color.rgb = RGBColor(100, 110, 120)

    lines = SOURCE.read_text(encoding="utf-8").splitlines()
    code = False
    for line in lines:
        if line.startswith("```"):
            code = not code
            continue
        if code:
            p = document.add_paragraph()
            p.paragraph_format.left_indent = Inches(0.2)
            p.paragraph_format.space_after = Pt(0)
            run = p.add_run(line or " ")
            run.font.name = "Liberation Mono"
            run.font.size = Pt(8)
            continue
        if not line.strip():
            continue
        image = re.fullmatch(r"!\[([^]]*)\]\(([^)]+)\)", line)
        if image:
            image_path = (ROOT / image.group(2)).resolve()
            if not image_path.is_file():
                raise FileNotFoundError(f"Report image not found: {image_path}")
            document.add_picture(str(image_path), width=Inches(6.2))
            document.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            continue
        heading = re.match(r"^(#{1,3})\s+(.*)$", line)
        if heading:
            level = len(heading.group(1))
            text = plain(heading.group(2))
            p = document.add_paragraph(text, style="Title" if level == 1 else f"Heading {level - 1}")
            if level == 1:
                p.paragraph_format.space_after = Pt(12)
            continue
        if line.startswith("- "):
            document.add_paragraph(plain(line[2:]), style="List Bullet")
            continue
        if line.startswith("|---") or line.startswith("| Nom prévu"):
            continue
        if line.startswith("|"):
            cells = [plain(cell.strip()) for cell in line.strip("|").split("|")]
            document.add_paragraph(" · ".join(cells))
            continue
        document.add_paragraph(plain(line))

    document.core_properties.title = "Contribution au rapport RansomGuard — membre C"
    document.core_properties.subject = "Capteur Zeek, moteur de détection et tableau de bord"
    document.core_properties.author = "RansomGuard — membre C"
    document.save(OUTPUT)
    print(OUTPUT)


if __name__ == "__main__":
    main()
