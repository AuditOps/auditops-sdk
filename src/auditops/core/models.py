from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from datetime import date
from datetime import datetime, timezone
from pathlib import Path
from .reporting.pdf_report_builder import PDFReportBuilder
from .evidence.reader import EvidenceReader
from .evidence.writer import EvidenceWriter
from .exclusions import ExclusionManager
from .publisher import Publisher
import json, logging, os, shutil
from zipfile import ZipFile, ZIP_DEFLATED
import mimetypes
import requests
from importlib.metadata import version

logger = logging.getLogger(__name__)


def get_risk_rating_str(risk_rating):
    if risk_rating == 0: return "Informational"
    elif risk_rating == 1: return "Low"
    elif risk_rating == 2: return "Medium"
    elif risk_rating == 3: return "High"
    else:
        raise ValueError(f"Invalid risk rating: {risk_rating}. Accepted values are 0 - 3.")


@dataclass
class AuditHelpers:
    reader: EvidenceReader
    writer: EvidenceWriter
    report_builder: PDFReportBuilder
    publisher: Publisher

    @classmethod
    def create(cls, root_dir="tmp"):
        return cls(
            reader=EvidenceReader(root_dir=root_dir),
            writer=EvidenceWriter(root_dir=root_dir),
            report_builder=PDFReportBuilder(),
            publisher=Publisher(),
        )


@dataclass(slots=True)
class Audit:
    # Required fields
    helpers: AuditHelpers
    title: str                              # Title of the audit report (ex. "AWS Internal Audit Report")
    # TODO: Make "audit_folder" an optional variable.
    audit_folder: str                       # Defines evidence and report location (ex. "aws/us_prod"). Will be under the "tmp" folder. Contains two subfolders: "audit_evidence" and "reports"

    # Audit configuration
    config: object | None = None            # Defines key variables for audit testing (ex. minimum password length)
    exclusions: ExclusionManager = field(default_factory=ExclusionManager)

    # Audit metadata
    auditor_name: str | None = None
    company_name: str | None = None
    executive_summary: str | None = None
    report_date: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d")
    )

    # Execution
    # TODO: Consider moving summary_mode to the JSON + PDF report build process.
    summary_mode: bool = False              # Anonymizes sample data when set to true.

    # Results
    scope: list[str] = field(default_factory=list)
    test_results: list[Test] = field(default_factory=list)
    additional_scoping_notes: list[str] = field(default_factory=list)   # Allows end users to add notes for each audit.

    def get_scope_formatted(self):
        html = []

        for item in self.scope:
            if ":" in item:
                label, value = item.split(":", 1)
                html.append(f"<b>{label}:</b> {value}")
            else:
                html.append(item)

        html_output = "<br/>".join(html)

        return html_output

    def to_dict(self):
        # TODO: Add customization to JSON report (ex. hide_sample_tables).
        return {
            "metadata": {
                "scope": self.scope,
                "report_date": self.report_date,
                "auditops_version": version('auditops')
            },
            "test_results": [t.to_dict(summary_mode=self.summary_mode) for t in self.test_results]
        }
    
    def run(self, collector, tester, min_risk_rating: int | None = 0, hide_test_tables=False, hide_sample_tables=False,
    skip_evidence_collection=False, use_cached_evidence = False, report_name="report", package_name="audit_package", 
    save_audit_package=False, hide_comments=False, hide_scope=False):

        if not skip_evidence_collection:      
            self.collect_evidence(collector, use_cached_evidence=use_cached_evidence)

        self.perform_testing(tester, min_risk_rating)
        self.save_reports(
            hide_test_tables=hide_test_tables,
            hide_sample_tables=hide_sample_tables,
            report_name=self._normalize_report_name(report_name),
            hide_comments=hide_comments,
            hide_scope=hide_scope
        )
        if save_audit_package:
            # NOTE: normalize_report_name is reused to drop .zip if it's used in the package name.
            package_name=self._normalize_report_name(package_name)
            self.save_audit_package(package_name)

    def _normalize_report_name(self, name: str) -> str:
        _KNOWN_EXTENSIONS = {".pdf", ".json", ".zip", ".html", ".csv", ".xlsx"}
        original = name
        path = Path(name.strip())
        # Loop handles doubled-up mistakes like "report.json.zip"
        while path.suffix.lower() in _KNOWN_EXTENSIONS:
            path = path.with_suffix("")
        if not path.name:
            raise ValueError(f"Invalid report_name: {original!r}")
        if str(path) != original:
            logger.warning("report_name %r normalized to %r", original, str(path))
        return str(path)

    def collect_evidence(self, collector, use_cached_evidence=False):
        audit_folder = self.reader.root_dir / self.audit_folder

        if not use_cached_evidence:
            # NOTE: Deleting the full audit folder (evidence + reports).
            # NOTE: Avoids confusion if the end user changes the report name.
            if audit_folder.exists():
                logger.info(f"Deleting audit folder: {audit_folder}.")

                # Delete audit folder.
                try:
                    if os.path.exists(audit_folder):
                        shutil.rmtree(audit_folder)
                except FileNotFoundError as e:
                    logger.error("Error: %s : %s" % (audit_folder, e.strerror))
                
                logger.info(f"Gathering evidence for: {self.title}")
        elif audit_folder.exists():
            logger.info(f"Using cached evidence in: {audit_folder}")
        else:
            logger.info(f"Gathering evidence for: {self.title}")
        
        # NOTE: Creating folders is prioritized for demonstrations.
        self.report_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        
        collector.gather_evidence(self)

    def perform_testing(self, tester, min_risk_rating: int | None = 0):
        logger.info(f"Performing testing for: {self.title}")

        all_tests = tester.run_tests(self)
        in_scope_tests = []
        for test in all_tests:
            # Filter out tests below specified risk rating.
            if test.risk_rating >= min_risk_rating:
                in_scope_tests.append(test)
        
        self.test_results = in_scope_tests
        self.scope = tester.get_scope()

        if min_risk_rating > 0:
            rating_str = get_risk_rating_str(min_risk_rating)
            self.scope.append(f"Minimum Risk Rating: {rating_str}")
        
        self.scope.extend(self.additional_scoping_notes)

    def save_reports(self, hide_test_tables=False, hide_sample_tables=False, report_name="report",
    save_json_report=True, save_pdf_report=True, save_audit_package=False, package_name="audit_package",
    hide_comments=False, hide_scope=False):
        logger.info(f"Saving reports for: {self.title}")

        # Create reports folder (ex. "/audit_evidence/reports").
        self.report_dir.mkdir(parents=True, exist_ok=True)

        # Save JSON report
        # TODO: Add customization to JSON report (ex. hide_test_tables).
        if save_json_report:
            with self.json_report_path(report_name=report_name).open("w", encoding="utf-8") as f:
                json.dump(self.to_dict(), f, indent=4, default=str)

        # Save PDF report
        if save_pdf_report:
            self.report_builder.build(
                self,
                str(self.pdf_report_path(report_name=report_name)),
                summary_mode=self.summary_mode,
                hide_test_tables=hide_test_tables,
                hide_sample_tables=hide_sample_tables,
                hide_comments=hide_comments,
                hide_scope=hide_scope
            )
        
        # Save Audit Package
        if save_audit_package:
            self.save_audit_package(self, package_name=package_name)

    def save_audit_package(self, package_name="audit_package") -> Path:
        """Saves a zip file containing the entire audit directory (reports and evidence)."""

        zip_path = self.audit_folder_dir / f"{package_name}.zip"

        with ZipFile(zip_path, "w", ZIP_DEFLATED) as zip_file:
            for file in self.audit_folder_dir.rglob("*"):
                if file == zip_path:
                    continue

                if file.is_file():
                    zip_file.write(
                        file,
                        arcname=file.relative_to(self.audit_folder_dir),
                    )

        return zip_path

    def upload(self, destination: str, **kwargs):
        logger.info(f"Uploading to {destination}.")
        return self.publisher.publish(self, destination=destination, **kwargs)

    @property
    def reader(self):
        return self.helpers.reader

    @property
    def writer(self):
        return self.helpers.writer

    @property
    def report_builder(self):
        return self.helpers.report_builder

    @property
    def publisher(self):
        return self.helpers.publisher

    @property
    def report_dir(self) -> Path:
        path = Path(self.reader.root_dir) / self.audit_folder / "reports"
        return path

    @property
    def evidence_dir(self) -> Path:
        path = Path(self.reader.root_dir) / self.audit_folder / "audit_evidence"
        return path

    @property
    def audit_folder_dir(self) -> Path:
        path = Path(self.reader.root_dir) / self.audit_folder
        return path

    def json_report_path(self, report_name="report") -> Path:
        return self.report_dir / f"{report_name}.json"

    def pdf_report_path(self, report_name="report") -> Path:
        return self.report_dir / f"{report_name}.pdf"
    
    @property
    def python_version(self):
        return version('auditops')

    @property
    def is_passing(self) -> bool:
        return all(test.is_passing or test.is_excluded for test in self.test_results)

@dataclass
class Sample:
    sample_id: Dict[str, Any]
    is_excluded: bool = False
    is_passing: bool = False        # NOTE: Default is "False" until logic determines the sample passes the testing criteria.
    comments: str = ""

    def __str__(self):
        return (
            f"sample_id: {self.sample_id}\n"
            f"is_excluded: {self.is_excluded}\n"
            f"is_passing: {self.is_passing}\n"
            f"comments: {self.comments}\n"
        )

    def to_dict(self, sample_number=None):
        # NOTE: sample_number is used if the audit is performed in "summary_mode".
        if sample_number:
            # Anonymyze the sample_id.
            sample_id = "Sample " + str(sample_number)
        else:
            sample_id = self.sample_id
        
        return {
            "sample_id": sample_id,
            "is_excluded": self.is_excluded,
            "is_passing": self.is_passing,
            "comments": self.comments,
        }


@dataclass
class Test:
    test_id: str
    test_description: str
    test_procedures: List[str]
    test_attributes: List[str]
    # Rating Matrix: 0 - Informational, 1 - Low, 2 - Medium, 3 - High.
    risk_rating: int
    table_headers: Optional[List[str]] = None
    framework_refs: List[str] = field(default_factory=list)    
    samples: List["Sample"] = field(default_factory=list)
    # NOTE: Default is "True" until there is a failing sample or other logic determines the test has failed.
    is_passing: bool = True
    is_excluded: bool = False
    comments: str = ""
    num_findings: int = 0
    num_exclusions: int = 0
    num_passing: int = 0
    total_population: int = 0
    remediation_url: str = ""
    sample_based_test: bool = True

    def __str__(self):
        return (
            f"test_id: {self.test_id}\n"
            f"test_description: {self.test_description}\n"
            f"risk_rating: {self.risk_rating}\n"
            f"is_passing: {self.is_passing}\n"
            f"comments: {self.comments}\n"         
        )

    def to_dict(self, summary_mode=False):
        result = {
            "test_id": self.test_id,
            "is_excluded": self.is_excluded,
            "is_passing": self.is_passing,            
            "test_description": self.test_description,
            "risk_rating": self.risk_rating,
            "comments": self.comments,
            "test_procedures": self.test_procedures,
            "test_attributes": self.test_attributes,
            "framework_refs": self.framework_refs,
            "remediation_url": self.remediation_url,
        }
        # Include samples, if present.
        if self.samples:          
            if summary_mode:
                # Anonymize samples when using summary mode.
                anonymized_samples = []
                for i, sample in enumerate(self.samples, start=1):
                    anonymized_samples.append(sample.to_dict(sample_number=i))
                result["samples"] = anonymized_samples
            else:
                result["samples"] = [s.to_dict() for s in self.samples]
            
            # NOTE: Allows end users to quickly copy/paste failing sample IDs into exclusion file.
            if not summary_mode:
                result["failing_sample_ids"] = [
                    s.sample_id for s in self.samples if not (s.is_passing or s.is_excluded)
                ]

        return result

    def get_risk_rating_str(self):
        return get_risk_rating_str(self.risk_rating)

    def add_sample(self, sample):
        self.samples.append(sample)


    def evaluate_samples(self, exclusions=None, test_id=None, sample_description="samples", sample_description_singular=None):
        self.total_population = len(self.samples)
        self.num_exclusions = 0
        self.num_findings = 0
        self.num_passing = 0

        for sample in self.samples:
            if exclusions:
                exclusion = exclusions.get_sample_exclusion(self.test_id, sample.sample_id)
                if exclusion:
                    sample.is_excluded = True
                    sample.comments = exclusion.rationale

            if sample.is_excluded:
                self.num_exclusions += 1
                continue

            if not sample.is_passing:
                self.num_findings += 1

        self.is_passing = self.num_findings == 0

        self.num_passing = self.total_population - self.num_findings - self.num_exclusions

        in_scope_population = self.total_population - self.num_exclusions

        if in_scope_population == 1 and sample_description_singular:
            sample_description = sample_description_singular

        #self.set_test_comments(sample_description=sample_description)
        self.set_test_comments(sample_description=sample_description, sample_description_singular=sample_description_singular)


    def fail(self, message: str):
        self.is_passing = False
        self.comments = message
        return self

    def set_test_comments(self, sample_description: str, sample_description_singular=None):
        in_scope_population = self.total_population - self.num_exclusions

        if not sample_description_singular:
            sample_description_singular = "resource"

        description = (
            sample_description_singular
            if in_scope_population == 1
            else sample_description
        )

        if in_scope_population == 0:
            self.comments = f"N/A - There were no in-scope {sample_description} in the population."

        elif self.is_passing:
            self.comments = (
                f"{in_scope_population} of {in_scope_population} "
                f"in-scope {description} met the testing criteria."
            )

        else:
            self.comments = (
                f"{self.num_findings} of {in_scope_population} "
                f"in-scope {description} did not meet the testing criteria."
            )

        self.set_exclusion_comment(sample_description, sample_description_singular)


    def set_exclusion_comment(self, sample_description: str, sample_description_singular=None):
        if self.num_exclusions == 0:
            return

        if not sample_description_singular:
            sample_description_singular = "resource"

        if self.num_exclusions == 1:
            self.comments += (
                f" 1 {sample_description_singular} was excluded by management."
            )
        else:
            self.comments += (
                f" {self.num_exclusions} {sample_description} were excluded by management."
            )