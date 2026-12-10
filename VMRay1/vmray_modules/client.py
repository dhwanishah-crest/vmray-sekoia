"""
Thin client for the VMRay Platform REST API.

Hand-rolled rather than built on the official `vmray-rest-api` package: that
package's error keeps only the status code, not the response headers, so it
cannot honour a 429's `Retry-After`. Here retries live at the transport layer
(urllib3 `Retry`, `respect_retry_after_header=True`): up to 3 retries per
request on 429/5xx, GET only.

Every failure is raised as a VMRayClientError subclass, so callers can catch
it per call — e.g. one report section — instead of one failure aborting the
whole report.

Endpoint paths and response shapes follow the VMRay Platform REST API OpenAPI
spec, v2026.2.1.
"""

import io
import re
import zipfile
from typing import Any

from requests import RequestException, Response, sessions
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

DEFAULT_USER_AGENT = "Sekoia-VMRay-Module"

# Retried automatically at the transport layer. 429 honours Retry-After via
# respect_retry_after_header; 5xx get capped exponential backoff instead.
_RETRY_STATUS_CODES = (429, 500, 502, 503, 504)
_RETRY_TOTAL = 3
# Only these are retried on an error status: retrying POST /sample/submit after a 502 could submit (and bill)
# the same URL or file twice if VMRay had accepted the first one. A POST is still retried on a failed connection.
_RETRY_METHODS = frozenset(["GET", "HEAD"])
_RETRY_AFTER_MAX = 90  # seconds — a Retry-After of hours would stall the playbook run
_BACKOFF_MAX = 30
# (connect, read) seconds: without a timeout a stalled connection hangs the action for good
_TIMEOUT = (10, 120)
# The screenshots of one analysis arrive as a ZIP: refuse an unexpectedly big one, and one that unpacks to far more
# than it should (a ZIP bomb), before anything is read into memory.
_SCREENSHOTS_MAX_ZIP_BYTES = 100 * 1024 * 1024
_SCREENSHOTS_MAX_UNPACKED_BYTES = 300 * 1024 * 1024
_SCREENSHOTS_FOLDER = "screenshots"
# What the screenshots/ folder of an analysis archive holds besides the screenshots themselves: a 128 px
# `thumbnail_<name>` of each one and an `index.log` ("timestamp_ms | size | hashes | name", one line per capture; an
# unchanged screen is stored once and listed again). Neither is a screenshot.
_SCREENSHOT_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp")
_THUMBNAIL_PREFIX = "thumbnail_"
_SCREENSHOTS_INDEX = "index.log"


class VMRayClientError(Exception):
    """Base class for every error this client raises."""


class VMRayAPIError(VMRayClientError):
    """The API answered 2xx but its own body envelope reports an error
    (`result` != "ok", or an `error_msg` field is present)."""


class BadResponseError(VMRayClientError):
    """The API answered with a non-2xx HTTP status, after the transport-level
    retry budget for 429/5xx was already exhausted."""

    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class UnknownHashTypeError(VMRayClientError):
    """A value that is not an md5 (32), sha1 (40) or sha256 (64) hex hash."""


_HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
_HEX = re.compile(r"[0-9a-fA-F]+")


def _hash_type(value: str) -> str:
    """The hash type of a hex hash. Anything else is refused before it reaches the URL path."""
    if len(value) in _HASH_TYPES and _HEX.fullmatch(value):
        return _HASH_TYPES[len(value)]
    raise UnknownHashTypeError(f"'{value}' is not a valid md5/sha1/sha256 hex hash.")


class VMRayConnectionError(VMRayClientError):
    """VMRay could not be reached, or did not answer in time, after the transport-level retries."""


class _VMRaySession(sessions.Session):
    """Every request gets a timeout, and a network failure (after the retries) is raised as a
    VMRayClientError like every other error of this client, so callers catch one exception type."""

    def request(self, method, url, *args, **kwargs):  # type: ignore[no-untyped-def,override]
        kwargs.setdefault("timeout", _TIMEOUT)
        try:
            return super().request(method, url, *args, **kwargs)
        except RequestException as exc:
            raise VMRayConnectionError(f"VMRay could not be reached: {type(exc).__name__}: {exc}") from exc


_ERROR_TEXT_MAX = 300  # characters of a non-JSON error body kept in the message


def _shorten(text: str) -> str:
    """A raw error body for an error message: whitespace collapsed, at most _ERROR_TEXT_MAX characters — a proxy's
    HTML error page would otherwise land whole in the playbook run's error."""
    text = " ".join(text.split())
    return text if len(text) <= _ERROR_TEXT_MAX else text[:_ERROR_TEXT_MAX] + "…"


def _drop_none(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None}


class VMRayClient:
    """
    Client for the VMRay Platform REST API.

    :param base_url: VMRay Platform URL, e.g. https://eu.cloud.vmray.com
    :param api_key: VMRay API key
    :param verify_ssl: verify the server's TLS certificate (False for a
        self-signed on-prem appliance)
    :param user_agent_suffix: appended to the User-Agent, e.g. the module
        version, so VMRay-side logs can identify the calling integration
    """

    # -- endpoint paths, one place, matching the OpenAPI spec verbatim -----
    _submit = "/rest/sample/submit"
    _sample_by_hash = "/rest/sample/{hash_type}/{hash_value}"
    _submission = "/rest/submission/{submission_id}"
    _sample = "/rest/sample/{sample_id}"
    _sample_vtis = "/rest/sample/{sample_id}/vtis"
    _sample_iocs = "/rest/sample/{sample_id}/iocs"
    _sample_mitre_attack = "/rest/sample/{sample_id}/mitre_attack"
    _sample_threat_names = "/rest/sample/{sample_id}/threat_names"
    _sample_classifications = "/rest/sample/{sample_id}/classifications"
    _sample_analyses = "/rest/analysis/sample/{sample_id}"
    _sample_submissions = "/rest/submission/sample/{sample_id}"
    _submission_analyses = "/rest/analysis/submission/{submission_id}"
    _analysis_archive = "/rest/analysis/{analysis_id}/archive/{archive_path}"
    _analysis_archive_whole = "/rest/analysis/{analysis_id}/archive"
    _sample_report = "/rest/sample/{sample_id}/report"
    _sample_relations_of_sample = "/rest/sample_relation/sample/{sample_id}"
    _sample_relations_of_submission = "/rest/sample_relation/submission/{submission_id}"
    _continuation = "/rest/continuation/{continuation_id}"

    def __init__(
        self,
        base_url: str,
        api_key: str,
        verify_ssl: bool = True,
        user_agent_suffix: str | None = None,
    ):
        # the OpenAPI spec's server URL ends in /rest; the endpoint paths below already carry it
        self.base_url = base_url.rstrip("/").removesuffix("/rest")
        self.session = _VMRaySession()
        user_agent = DEFAULT_USER_AGENT + (f" ({user_agent_suffix})" if user_agent_suffix else "")
        self.session.headers.update(
            {
                "Authorization": f"api_key {api_key}",
                "Accept": "application/json",
                "User-Agent": user_agent,
            }
        )
        self.session.verify = verify_ssl
        self._mount_retry_adapter()

    def _mount_retry_adapter(self) -> None:
        """Retries 429/5xx at the transport layer. `respect_retry_after_header`
        makes urllib3 honour the server's `Retry-After` value directly — the
        reason this client is hand-rolled rather than built on VMRay's
        `vmray-rest-api` package, whose errors drop the response headers."""
        retry = Retry(
            total=_RETRY_TOTAL,
            connect=_RETRY_TOTAL,
            read=_RETRY_TOTAL,
            status=_RETRY_TOTAL,
            status_forcelist=_RETRY_STATUS_CODES,
            allowed_methods=_RETRY_METHODS,
            backoff_factor=1,
            backoff_max=_BACKOFF_MAX,
            respect_retry_after_header=True,
            retry_after_max=_RETRY_AFTER_MAX,
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def _raise_for_status(self, res: Response) -> None:
        """Check 1 of 3 on every response: the HTTP status (2 and 3 are in _body)."""
        if not (200 <= res.status_code < 300):
            message = _shorten(res.text)
            try:
                body = res.json()
                if isinstance(body, dict) and body.get("error_msg"):
                    message = body["error_msg"]
            except ValueError:
                pass
            raise BadResponseError(f"VMRay API request failed (HTTP {res.status_code}): {message}", res.status_code)

    def _check_response(self, res: Response) -> Any:
        """Checks 1-3 (HTTP status, a JSON object, its `result` field — checked
        even on a 200), then follows continuation-id pagination, drained
        immediately since a continuation id is single-shot per the API docs."""
        body = self._body(res)
        data = body.get("data", [])
        continuation_id = body.get("continuation_id")
        # only a list is paginated; a single object never carries more pages
        while continuation_id and isinstance(data, list):
            body = self._body(self.session.get(self._url(self._continuation.format(continuation_id=continuation_id))))
            more = body.get("data") or []
            data.extend(more if isinstance(more, list) else [more])
            continuation_id = body.get("continuation_id")

        return data

    def _body(self, res: Response) -> dict[str, Any]:
        """The checked JSON envelope of one response: HTTP status, then a JSON object, then `result`."""
        self._raise_for_status(res)
        try:
            body = res.json()
        except ValueError as exc:  # e.g. a proxy's HTML page, or base_url pointing at the web UI
            raise VMRayAPIError(f"VMRay answered with something other than JSON (HTTP {res.status_code})") from exc
        if not isinstance(body, dict):
            raise VMRayAPIError("VMRay answered with an unexpected JSON body")
        if body.get("result") != "ok":
            # check 3 — a 2xx whose envelope still reports an error
            raise VMRayAPIError(body.get("error_msg") or "VMRay API returned an unspecified error.")
        return body

    # -- submission -------------------------------------------------------

    @staticmethod
    def _submit_form(tags: list[str] | None, reanalyze: bool, extra_params: dict[str, Any]) -> dict[str, Any]:
        """The POST /sample/submit form fields every submission shares. `analysis_caching` is not sent: it takes
        'disabled'/'enabled'/'smart'/'legacy', and left out the VMRay user's own setting applies."""
        tags = [t.strip() for t in tags or [] if t and t.strip()]
        return _drop_none(
            {
                "reanalyze": True if reanalyze else None,  # left out when false
                "tags": ",".join(tags) if tags else None,
                **extra_params,
            }
        )

    def submit_url(
        self,
        sample_url: str,
        tags: list[str] | None = None,
        reanalyze: bool = False,
        **extra_params: Any,
    ) -> dict[str, Any]:
        """POST /sample/submit with the form field `sample_url`."""
        form = {"sample_url": sample_url, **self._submit_form(tags, reanalyze, extra_params)}
        return self._check_response(self.session.post(self._url(self._submit), data=form))

    def submit_sample(
        self,
        file_name: str,
        content: bytes,
        tags: list[str] | None = None,
        reanalyze: bool = False,
        **extra_params: Any,
    ) -> dict[str, Any]:
        """POST /sample/submit with one file as multipart `sample_file`; the other fields are the same form fields as
        a URL submission. VMRay detects the file type from its content, so `file_name` only labels the sample."""
        return self._check_response(
            self.session.post(
                self._url(self._submit),
                data=self._submit_form(tags, reanalyze, extra_params),
                files={"sample_file": (file_name, content, "application/octet-stream")},
            )
        )

    def get_submission(self, submission_id: int) -> dict[str, Any]:
        return self._check_response(self.session.get(self._url(self._submission.format(submission_id=submission_id))))

    # -- sample -------------------------------------------------------------

    def get_sample(self, sample_id: int) -> dict[str, Any]:
        return self._check_response(self.session.get(self._url(self._sample.format(sample_id=sample_id))))

    def get_samples_by_hash(self, sample_hash: str) -> list[dict[str, Any]]:
        """Zero-quota lookup. Returns [] if VMRay has never analysed this hash."""
        return self._check_response(
            self.session.get(
                self._url(self._sample_by_hash.format(hash_type=_hash_type(sample_hash), hash_value=sample_hash))
            )
        )

    def get_sample_relations(
        self, sample_id: int | None = None, submission_id: int | None = None
    ) -> list[dict[str, Any]]:
        """The relation records (how samples found inside another sample link to it) of one sample, or of
        one submission when no sample is given. The records come back as VMRay sends them."""
        if sample_id is not None:
            path = self._sample_relations_of_sample.format(sample_id=sample_id)
        elif submission_id is not None:
            path = self._sample_relations_of_submission.format(submission_id=submission_id)
        else:
            raise ValueError("sample_id or submission_id is required")
        data = self._check_response(self.session.get(self._url(path)))
        if isinstance(data, dict):  # a single record is not wrapped in a list
            return [data]
        return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []

    def get_sample_threat_indicators(self, sample_id: int) -> dict[str, Any]:
        return self._check_response(self.session.get(self._url(self._sample_vtis.format(sample_id=sample_id))))

    def get_sample_iocs(self, sample_id: int, severity: str | None = None) -> dict[str, Any]:
        params = _drop_none({"ioc_severity": severity})
        return self._check_response(
            self.session.get(self._url(self._sample_iocs.format(sample_id=sample_id)), params=params)
        )

    def get_sample_mitre_attack(self, sample_id: int) -> dict[str, Any]:
        return self._check_response(self.session.get(self._url(self._sample_mitre_attack.format(sample_id=sample_id))))

    def get_sample_threat_names(self, sample_id: int) -> list[str]:
        """Unique threat names of the sample and its recursive children (children: 2026.2+ only)."""
        data = self._check_response(self.session.get(self._url(self._sample_threat_names.format(sample_id=sample_id))))
        entries = data.get("sample_threat_names", []) + data.get("children_threat_names", [])
        return sorted({e["threat_name"] for e in entries if e.get("threat_name")})

    def get_sample_classifications(self, sample_id: int) -> list[str]:
        """Unique classifications of the sample and its recursive children (children: 2026.2+ only)."""
        data = self._check_response(
            self.session.get(self._url(self._sample_classifications.format(sample_id=sample_id)))
        )
        entries = data.get("sample_classifications", []) + data.get("children_classifications", [])
        return sorted({e["classification_name"] for e in entries if e.get("classification_name")})

    def get_sample_latest_submission(self, sample_id: int) -> dict[str, Any] | None:
        submissions = self._check_response(
            self.session.get(self._url(self._sample_submissions.format(sample_id=sample_id)))
        )
        if not submissions:
            return None
        return max(submissions, key=lambda submission: submission.get("submission_created", ""))

    def get_sample_analyses(self, sample_id: int, verdicts: list[str] | None = None) -> list[dict[str, Any]]:
        """Analyses of the sample's LATEST submission — the run its current verdict
        comes from — falling back to every analysis of the sample if it has no
        submission. One sample can carry several analyses (different VM profiles)."""
        latest_submission = self.get_sample_latest_submission(sample_id)
        if latest_submission:
            return self.get_submission_analyses(latest_submission["submission_id"], verdicts=verdicts)
        analyses = self._check_response(self.session.get(self._url(self._sample_analyses.format(sample_id=sample_id))))
        return self._filter_analyses_by_verdict(analyses, verdicts)

    def get_submission_analyses(self, submission_id: int, verdicts: list[str] | None = None) -> list[dict[str, Any]]:
        analyses = self._check_response(
            self.session.get(self._url(self._submission_analyses.format(submission_id=submission_id)))
        )
        return self._filter_analyses_by_verdict(analyses, verdicts)

    def get_analysis_screenshots(self, analysis_id: int) -> list[tuple[str, bytes]]:
        """Every screenshot of an analysis, in ONE call: GET /rest/analysis/{id}/archive?filename=screenshots, a ZIP
        of the archive's `screenshots/` folder. Returns [(name, image bytes)], the name relative to that folder, in
        the ZIP's order. An analysis without screenshots (HTTP 404, e.g. a static analysis) raises BadResponseError
        with status 404; a ZIP that holds no file gives an empty list."""
        content = self._download(
            self._analysis_archive_whole.format(analysis_id=analysis_id),
            _SCREENSHOTS_MAX_ZIP_BYTES,
            params={"filename": _SCREENSHOTS_FOLDER},
        )[0]
        try:
            archive = zipfile.ZipFile(io.BytesIO(content))
        except zipfile.BadZipFile as exc:
            raise VMRayAPIError("VMRay's screenshots answer is not a valid ZIP archive") from exc
        with archive:
            members = [info for info in archive.infolist() if not info.is_dir()]
            prefix = f"{_SCREENSHOTS_FOLDER}/"
            # Only the screenshots/ folder: if VMRay ignores the filter and sends the whole archive, its logs and
            # reports must not be taken for images.
            in_folder = [info for info in members if info.filename.startswith(prefix)]
            if members and not in_folder:
                found = ", ".join(info.filename for info in members[:5])
                raise VMRayAPIError(f"VMRay's answer holds no file under {prefix} (it holds: {found})")
            # Image files only: not the index.log, and not the thumbnail VMRay stores next to each screenshot.
            shots = [
                info
                for info in in_folder
                if info.filename.lower().endswith(_SCREENSHOT_EXTENSIONS)
                and not info.filename.removeprefix(prefix).startswith(_THUMBNAIL_PREFIX)
            ]
            if sum(info.file_size for info in shots) > _SCREENSHOTS_MAX_UNPACKED_BYTES:
                raise VMRayAPIError("VMRay's screenshots archive is far larger once unpacked than allowed")
            names = [info.filename.removeprefix(prefix) for info in shots]
            order = self._screenshots_taken_order(archive, prefix) if len(shots) > 1 else {}
            ranked = sorted(zip(names, shots), key=lambda pair: order.get(pair[0], len(order)))  # stable: ZIP order
            return [(name, archive.read(info)) for name, info in ranked]

    @staticmethod
    def _screenshots_taken_order(archive: zipfile.ZipFile, prefix: str) -> dict[str, int]:
        """{screenshot name: rank} by when each was first captured, read from the folder's index.log. Best effort:
        a missing or unreadable index gives {}, and the screenshots then keep the ZIP's order."""
        try:
            lines = archive.read(f"{prefix}{_SCREENSHOTS_INDEX}").decode("utf-8", "replace").splitlines()
        except KeyError:
            return {}
        first_seen: dict[str, int] = {}
        for line in lines:
            fields = [field.strip() for field in line.split("|")]
            if len(fields) < 2 or not fields[0].isdigit():
                continue
            first_seen.setdefault(fields[-1], int(fields[0]))
        return {name: rank for rank, (name, _) in enumerate(sorted(first_seen.items(), key=lambda item: item[1]))}

    def _download(self, path: str, max_bytes: int, params: dict[str, str] | None = None) -> tuple[bytes, str]:
        """GET a binary answer and return (its bytes, its Content-Type). Fails with a clear error instead of
        loading an answer larger than `max_bytes` into memory."""
        res = self.session.get(self._url(path), params=params, stream=True)
        try:
            self._raise_for_status(res)
            too_big = VMRayAPIError(f"VMRay's answer is larger than {max_bytes // (1024 * 1024)} MB")
            declared = res.headers.get("Content-Length", "")
            if declared.isdigit() and int(declared) > max_bytes:
                raise too_big
            chunks: list[bytes] = []
            size = 0
            for chunk in res.iter_content(chunk_size=1024 * 1024):
                size += len(chunk)
                if size > max_bytes:
                    raise too_big
                chunks.append(chunk)
            return b"".join(chunks), res.headers.get("Content-Type", "")
        finally:
            res.close()

    def download_analysis_archive(self, analysis_id: int, archive_path: str | None, max_bytes: int) -> bytes:
        """The whole analysis archive (a ZIP), or one file of it when `archive_path` is given."""
        if archive_path:
            path = self._analysis_archive.format(analysis_id=analysis_id, archive_path=archive_path)
        else:
            path = self._analysis_archive_whole.format(analysis_id=analysis_id)
        return self._download(path, max_bytes)[0]

    def download_sample_report(self, sample_id: int, max_bytes: int) -> tuple[bytes, str]:
        """GET /sample/{id}/report exactly as VMRay sends it: (bytes, Content-Type)."""
        return self._download(self._sample_report.format(sample_id=sample_id), max_bytes)

    @staticmethod
    def _filter_analyses_by_verdict(
        analyses: list[dict[str, Any]], verdicts: list[str] | None
    ) -> list[dict[str, Any]]:
        wanted = {v.strip().lower() for v in verdicts or [] if v}
        if not wanted:
            return analyses
        return [a for a in analyses if (a.get("analysis_verdict") or "").lower() in wanted]
