"""GetSampleScreenshots — save the screenshots VMRay took while analysing a sample.

Reads the analyses of the sample's latest submission, newest first, and for each one downloads the `screenshots/`
folder of its analysis archive in one call (GET /rest/analysis/{id}/archive?filenames=screenshots, a ZIP), then saves
each screenshot as a file on the playbook run's data path and returns the paths as `files` (`[{"path": ...}]`, the
shape the other file actions take). The images are saved as VMRay
has them: nothing is embedded in the result, which would be far larger than Sekoia accepts as an action result.
Costs no quota.

Takes the `found` branch when at least one screenshot was saved and `not_found` otherwise. An analysis without a
screenshots (VMRay answers 404, e.g. a static analysis) simply has none and is not an error; one whose screenshots
cannot be downloaded is named in `errors`, and the others are still saved.
"""

from pathlib import PurePosixPath

from vmray_modules.base import VMRayAction
from vmray_modules.build_report_action import _RECOVERABLE, _describe
from vmray_modules.client import BadResponseError
from vmray_modules.sample_helpers import resolve_sample_id, save_file
from vmray_modules.sample_models import GetSampleScreenshotsArguments, GetSampleScreenshotsResults, ScreenshotFile


class GetSampleScreenshots(VMRayAction):
    name = "Get Sample Screenshots"
    description = (
        "Save the screenshots VMRay took while analysing a sample as files in the playbook run's storage — costs no "
        "quota."
    )
    results_model = GetSampleScreenshotsResults

    def run(self, arguments: GetSampleScreenshotsArguments) -> GetSampleScreenshotsResults:
        sample_id = resolve_sample_id(self.client, arguments.sample_id, arguments.submission_id)
        analyses = self.client.get_sample_analyses(sample_id)
        analyses = sorted(analyses, key=lambda a: a.get("analysis_created") or "", reverse=True)

        saved: list[ScreenshotFile] = []
        errors: dict[str, str] = {}
        for analysis in analyses:
            if len(saved) >= arguments.max_screenshots:
                break
            analysis_id = analysis.get("analysis_id")
            if not isinstance(analysis_id, int):
                continue
            for name, content in self._screenshots(analysis_id, errors):
                if len(saved) >= arguments.max_screenshots:
                    break
                filename, _ = save_file(self, f"vmray-screenshot-{analysis_id}", name, content)
                saved.append(
                    ScreenshotFile(
                        path=filename, analysis_id=analysis_id, name=PurePosixPath(name).name, size=len(content)
                    )
                )

        self.set_output("found" if saved else "not_found", True)
        return GetSampleScreenshotsResults(
            found=bool(saved),
            sample_id=sample_id,
            screenshot_count=len(saved),
            files=[{"path": s.path} for s in saved],
            screenshots=saved,
            errors=errors,
        )

    def _screenshots(self, analysis_id: int, errors: dict[str, str]) -> list[tuple[str, bytes]]:
        """The screenshots of one analysis; what could not be downloaded lands in `errors`."""
        try:
            return self.client.get_analysis_screenshots(analysis_id)
        except BadResponseError as exc:
            if exc.status_code != 404:
                errors[f"screenshots:{analysis_id}"] = f"screenshots could not be downloaded: {_describe(exc)}"
        except _RECOVERABLE as exc:
            errors[f"screenshots:{analysis_id}"] = f"screenshots could not be downloaded: {_describe(exc)}"
        return []
