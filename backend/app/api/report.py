from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse

from app.core.auth import require_user
from app.core.errors import internal_error
from app.schemas.report import ReportRequest
from app.services.audit_log import audited
from app.services.evaluation_pipeline import run_evaluation
from app.services.report_service import render_report_html

router = APIRouter(prefix="/api/v1", tags=["report"])


@router.post("/report", response_class=HTMLResponse)
def build_report(payload: ReportRequest, username: str = Depends(require_user)):
    """Evaluate the given inputs again and return a printable HTML report.

    The report is always built from a fresh server-side evaluation. Results
    are not accepted from the client, so a report cannot show a decision the
    engine did not produce.
    """
    with audited(
        "report.create",
        username,
        pack_ids=[item.pack_id for item in payload.evaluations],
        cloud_evidence_id=payload.cloud_evidence_id,
    ) as audit:
        try:
            results = [
                run_evaluation(
                    pack_id=item.pack_id,
                    aws_data=item.aws_data,
                    policy_data=item.policy_data,
                    cloud_evidence_id=payload.cloud_evidence_id,
                    owner=username,
                )
                for item in payload.evaluations
            ]
            html = render_report_html(results, title=payload.title)
        except FileNotFoundError as e:
            raise HTTPException(status_code=404, detail=str(e)) from e
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        except Exception as e:
            raise internal_error(e, "report generation") from e
        audit["final_decisions"] = [result.get("final_decision") for result in results]
        return HTMLResponse(
            content=html,
            headers={
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            },
        )
