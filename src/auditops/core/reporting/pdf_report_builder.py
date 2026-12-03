from datetime import datetime, timezone
from pathlib import Path
from reportlab.lib.pagesizes import LETTER
from reportlab.platypus import (
    SimpleDocTemplate, Table, Paragraph, Spacer, PageBreak, KeepTogether, Image)
from reportlab.lib.styles import getSampleStyleSheet
from .styles import (LABEL_STYLE, VALUE_STYLE, LIST_STYLE, CENTER_STYLE, PASS_COLOR,
    FAIL_COLOR, TABLE_STYLE_HIGHLIGHT_ROW, TABLE_STYLE_HIGHLIGHT_COLUMN, SUB_BULLET_STYLE)
from importlib.resources import files
import logging, re
from html import escape

logger = logging.getLogger(__name__)


class PDFReportBuilder:
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self.page_width, _ = LETTER

    def _format_pct(self, match_count, test_count):
        # Formats percentage with one decimal point (ex. 99.9%)
        if test_count == 0:
            return f"0%"
        pct = (match_count / test_count) * 100
        return f"{pct:.1f}%"

    def _label(self, text, style=LABEL_STYLE):
        return Paragraph(text, style)

    def _value(self, text, style=VALUE_STYLE):
        return Paragraph(str(text), style)

    def _logo(self, logo_path, width=300):
        logo = Image(logo_path)
        aspect = logo.imageHeight / logo.imageWidth
        logo.drawWidth = width
        logo.drawHeight = width * aspect

        return logo

    def _table(self, data, col_widths=None, style=None,
        h_align="LEFT", v_align="TOP"):
        table = Table(data, colWidths=col_widths, hAlign=h_align, vAlign=v_align)

        if style:
            table.setStyle(style)

        return table

    def _status_paragraph(self, passed, style=VALUE_STYLE):
        color = PASS_COLOR if passed else FAIL_COLOR
        text = "Pass" if passed else "Fail"
        return self._value(f"<font color='{color}'>{text}</font>", style=style)


    def build(self, audit, filename, summary_mode=False, hide_test_tables=False,
    hide_sample_tables=False, hide_framework_refs=False):
        """Generate a PDF audit report."""

        tests = sorted(
            audit.test_results,
            key=lambda t: (t.is_excluded, t.is_passing, -t.risk_rating),
        )
        elements = []

        # Generate safe, consistent anchors for tests with detail pages.
        test_anchors = {
            id(test): f"test_{i}"
            for i, test in enumerate(tests)
            if not test.is_excluded
        }

        doc = SimpleDocTemplate(
            filename,
            pagesize=LETTER,
            title=audit.title,
            author=audit.auditor_name or "",
            subject="Audit report findings and testing instruction for reperformance.",
        )

        # Add logo
        try:
            logo_path = files("auditops.core.reporting.assets").joinpath("logo.png")

            if logo_path.is_file():
                elements.append(self._logo(logo_path))
                elements.append(Spacer(1, 18))
        except (ModuleNotFoundError, FileNotFoundError):
            logger.warning("Unable to add AuditOps logo.")

        # Add title
        elements.append(self._value(audit.title, style=self.styles["Title"]))
        elements.append(Spacer(1, 18))

        # Add cover page table
        elements.append(self._render_cover_page_table(audit))
        elements.append(Spacer(1, 18))

        # Add executive summary
        if audit.executive_summary:
            elements.extend(self._render_executive_summary(audit.executive_summary))        

        # Add test results summary
        elements.append(
            Paragraph(
                '<a name="test_summary_header"/>Test Summary',
                self.styles["Heading1"],
            )
        )
        elements.append(Spacer(1, 12))
        elements.append(
            self._render_test_summary_table(
                tests,
                test_anchors=test_anchors,
                link_to_details=not hide_test_tables,
            )
        )

        # Add detailed test tables only when requested.
        if not hide_test_tables:
            elements.append(PageBreak())

            for test in tests:
                if test.is_excluded:
                    continue

                anchor = test_anchors[id(test)]
                link_text = (
                    f'<a name="{anchor}"/>'
                    '<a href="#test_summary_header" color="blue">'
                    '<b>BACK TO TEST SUMMARY</b></a>'
                )

                elements.append(Paragraph(link_text, self.styles["Normal"]))
                elements.append(Spacer(1, 18))
                elements.append(
                    KeepTogether(self._render_test_details_table(test))
                )
                elements.append(Spacer(1, 12))

                if not hide_sample_tables and test.table_headers:
                    elements.append(
                        self._render_test_sample_table(
                            test,
                            summary_mode=summary_mode,
                        )
                    )

                elements.append(PageBreak())

        # Build the PDF once, regardless of the selected layout.
        doc.build(elements)

    def _render_cover_page_table(self, audit, hide_excluded_tests=True):
        tests = audit.test_results
        excluded = sum(t.is_excluded for t in tests)
        test_count = len(tests) - excluded
        passed = sum(t.is_passing for t in tests if not t.is_excluded)

        conclusion = (
            f"{'Exceptions Noted.' if passed < test_count else 'No Exceptions Noted.'} "
            f"{passed} of {test_count} monitoring tests passed ({self._format_pct(passed, test_count)})."
        )

        if excluded and not hide_excluded_tests:
            conclusion += f" {excluded} tests excluded."

        rows = [
            ("Report Date", datetime.now(timezone.utc).strftime("%Y-%m-%d")),
            ("AuditOps Version", audit.python_version),
            ("Conclusion", conclusion),
        ]
        
        if len(audit.scope) > 0:
            rows.append(("Scope", audit.get_scope_formatted()))

        if audit.auditor_name is not None:
            rows.insert(0, ("Prepared By", audit.auditor_name))

        if audit.company_name is not None:
            rows.insert(1, ("Company Name", audit.company_name))

        metadata = [
            [self._label(k), self._value(v)]
            for k, v in rows
        ]
        return self._table(metadata, col_widths=[150, 200], style=TABLE_STYLE_HIGHLIGHT_COLUMN, h_align="CENTER")

    def _render_test_summary_table(self, tests, test_anchors=None, link_to_details=True, hide_excluded_tests=True):
        """Create a summary of all test results."""

        rows = [[
            self._label("Test"),
            self._label("Result"),
            self._label("Risk"),
            self._label("Comments"),
        ]]

        test_anchors = test_anchors or {}

        for test in tests:
            if test.is_excluded or not link_to_details:
                test_desc_str = (
                    f"<b>{test.test_id}</b>: {test.test_description}"
                )
            else:
                anchor = test_anchors[id(test)]
                test_desc_str = (
                    f'<a href="#{anchor}" color="blue">'
                    f"<b>{test.test_id}</b></a>: "
                    f"{test.test_description}"
                )

            new_row = [
                self._value(test_desc_str),
                self._value("Excluded") if test.is_excluded else self._status_paragraph(test.is_passing),
                self._value(test.get_risk_rating_str()),
                self._value(self._create_test_summary_formatted(test)),
            ]

            if not test.is_excluded or not hide_excluded_tests:
                rows.append(new_row)

        return self._table(
            rows,
            col_widths=[220, 60, 70, 140],
            style=TABLE_STYLE_HIGHLIGHT_ROW,
        )

    def _render_test_details_table(self, test, hide_framework_refs = False):
        test_procedures = []
        procedure_number = 0

        for item in test.test_procedures:
            if item.lstrip().startswith("- "):
                text = self._format_procedure(item.lstrip()[2:])

                test_procedures.append(
                    Paragraph(f"• {text}", SUB_BULLET_STYLE,)
                )
            else:
                procedure_number += 1
                text = self._format_procedure(f"{procedure_number}. {item}")

                test_procedures.append(
                    Paragraph(text, LIST_STYLE)
                )
        
        # Build summary table
        table_data = [
            [self._label("Test ID"), self._value(test.test_id)],
            [self._label("Test Description"), self._value(test.test_description)],
            [self._label("Risk Rating"), self._value(test.get_risk_rating_str())],
            [self._label("Test Procedures"), test_procedures],
            [self._label("Conclusion"), self._status_paragraph(test.is_passing)],
        ]

        if test.test_attributes:
            test_attributes = [
                self._value(f"• {item}", LIST_STYLE)
                for item in test.test_attributes
            ]
            # Add test attributes only when populated.
            table_data.insert(-2, [self._label("Test Attributes"), test_attributes])

        if not hide_framework_refs and test.framework_refs:
            framework_refs = [
                self._value(f"• {item}", LIST_STYLE)
                for item in test.framework_refs
            ]
            table_data.insert(-2, [self._label("Framework References"), framework_refs])

        # Add row to summary table if test failed and comments is populated.
        if not test.is_passing and test.comments:
            table_data.append([self._label("Comments"), self._value(test.comments)])

        if test.remediation_url:
            url = escape(test.remediation_url.strip(), quote=True)
            hyperlink = f'<link href="{url}" color="blue"><u>View Remediation Guidance</u></link>'
            table_data.append([
                self._label("Remediation Guidance"),
                Paragraph(hyperlink, VALUE_STYLE),
            ]) 

        table_width = self.page_width - 2 * 72
        return self._table(table_data, col_widths=[table_width * 0.25, table_width * 0.75],
         style=TABLE_STYLE_HIGHLIGHT_COLUMN)

    def _render_test_sample_table(self, test, summary_mode=False):
        # Sort failing samples to top of the table.
        samples = sorted(test.samples, key=lambda s: (s.is_passing, s.is_excluded))
        #samples = sorted(test.samples, key=lambda s: (s.is_passing))

        table_data = []
        # Build header row (Ex. ["Bucket Name", "Results", "Comments]")
        table_data.append([self._label(h) for h in test.table_headers])
        for i, sample in enumerate(samples, 1):
            row = []
            for val in sample.sample_id.values():
                if summary_mode:
                    row.append(self._value(f"Sample: {i}"))
                else:
                    row.append(self._value(val))

            # Document Result
            if sample.is_excluded:
                row.append(self._value("Excluded", style=CENTER_STYLE))
                row.append(self._value(str(sample.comments)))
            else:
                row.append(self._status_paragraph(sample.is_passing, CENTER_STYLE))
                if not sample.is_passing:
                    # Add comments if sample failed.
                    row.append(self._value(str(sample.comments)))

            table_data.append(row)

        table_width = self.page_width - 2 * 72
        col_width = table_width / len(table_data[0]) # divide evenly across columns
        col_widths = [col_width] * len(table_data[0])
        return self._table(table_data, col_widths=col_widths, style=TABLE_STYLE_HIGHLIGHT_ROW)
    
    def _create_test_summary_formatted(self, test):
        test_summary = ""

        if test.total_population == 0:
            return test.comments if not test.is_passing else ""
        else:
            test_summary = ""
            test_summary += f"- Population: {test.total_population}"
            passing_pct = self._format_pct(test.num_passing, test.total_population)
            test_summary += f"<br/>- Passing: {test.num_passing} ({passing_pct})"
            if test.num_findings > 0:
                failing_pct = self._format_pct(test.num_findings, test.total_population)
                test_summary += f"<br/>- Failing: {test.num_findings} ({failing_pct})"
            if test.num_exclusions > 0:
                exclusion_pct = self._format_pct(test.num_exclusions, test.total_population)
                test_summary += f"<br/>- Excluded: {test.num_exclusions} ({exclusion_pct})"
            
            return test_summary
    
    def _format_procedure(self, text):
        pattern = r"\[([^\]]+)\]\((https?://[^)]+)\)"

        parts = []
        last_position = 0

        for match in re.finditer(pattern, text):
            parts.append(escape(text[last_position:match.start()]))

            label = escape(match.group(1))
            url = escape(match.group(2), quote=True)

            parts.append(
                f'<link href="{url}" color="blue"><u>{label}</u></link>'
            )

            last_position = match.end()

        parts.append(escape(text[last_position:]))

        return "".join(parts)

    def _render_executive_summary(self, summary):
        return [
            Paragraph("Executive Summary", self.styles["Heading1"]),
            Paragraph(summary, VALUE_STYLE),
            Spacer(1, 18),
        ]