from markdown_pdf import Section, MarkdownPdf

pdf = MarkdownPdf()
with open("CTF_Report.md", "r", encoding="utf-8") as f:
    content = f.read()

pdf.add_section(Section(content))
pdf.save("CTF_Report.pdf")
print("PDF generated successfully.")
