from pathlib import Path
import mimetypes
import requests

class Publisher:
    """Uploads a specific file (JSON, PDF, or ZIP) to a supported destination."""

    VALID_DESTINATIONS = {"s3", "portal", "auditops"}
    VALID_EXTENSIONS = {".json", ".pdf", ".zip"}

    def publish(self, audit, destination: str, file_name: str = "report.pdf", **kwargs):
        """
        file_name options:
            <name>.json -> JSON report (default: report.pdf)
            <name>.pdf  -> PDF report
            <name>.zip  -> Zip of the full audit folder (reports and evidence)
        ...
        """

        destination = destination.lower()
        extension = Path(file_name).suffix.lower()

        if destination not in self.VALID_DESTINATIONS:
            raise ValueError(
                f"Invalid destination '{destination}'. "
                f"Valid options: {', '.join(sorted(self.VALID_DESTINATIONS))}."
            )

        if extension not in self.VALID_EXTENSIONS:
            raise ValueError(
                f"Invalid file_name '{file_name}'. "
                f"Must end in one of: {', '.join(sorted(self.VALID_EXTENSIONS))}."
            )

        upload_file = self._get_upload_file(audit, file_name)

        if destination == "s3":
            self._upload_s3(upload_file, **kwargs)

        elif destination == "portal":
            self._upload_portal(upload_file, **kwargs)

        elif destination == "auditops":
            payload = kwargs.get("payload", {})

            if not payload and kwargs.get("client_email"):
                payload = {
                    "client_email": kwargs["client_email"],
                }

            self._upload_portal(
                upload_file,
                upload_url="https://upload.auditops.io",
                payload=payload
            )

    def _get_upload_file(self, audit, file_name: str) -> Path:
        """Return the file that should be uploaded."""

        file_name = Path(file_name).name  # ignore any directory parts

        if file_name.lower().endswith(".zip"):
            upload_file = audit.audit_folder_dir / file_name
        else:      
            upload_file = audit.report_dir / file_name
        
        if not upload_file.exists():
            raise FileNotFoundError(f"Upload file not found: {upload_file}")
        
        return upload_file

    def _upload_s3(self, file_path: Path, **kwargs):
        """
        Upload a report or full audit package to Amazon S3.

        Required kwargs:
            bucket: str
            client: boto3 S3 client

        Optional kwargs:
            key: S3 object key (defaults to file name)
        """

        bucket = kwargs.get("bucket")
        client = kwargs.get("client")
        key = kwargs.get("key", file_path.name)

        if not bucket:
            raise ValueError("'bucket' is required when uploading to S3.")

        if client is None:
            raise ValueError("'client' is required when uploading to S3.")

        if not file_path.exists():
            raise FileNotFoundError(f"Upload file does not exist: {file_path}")

        content_type = (
            mimetypes.guess_type(file_path)[0]
            or "application/octet-stream"
        )

        client.upload_file(
            Filename=str(file_path),
            Bucket=bucket,
            Key=key,
            ExtraArgs={"ContentType": content_type},
        )

        return {
            "bucket": bucket,
            "key": key,
        }

    def _upload_portal(self, file_path: Path, *, upload_url: str, payload: dict, timeout: int = 30):
        """Upload a report to an auditor portal."""

        content_type = (
            mimetypes.guess_type(file_path)[0]
            or "application/octet-stream"
        )

        with file_path.open("rb") as f:
            response = requests.post(
                upload_url,
                data=payload,
                files={
                    "file": (
                        file_path.name,
                        f,
                        content_type,
                    )
                },
                timeout=timeout,
            )

        response.raise_for_status()

        return response.json()