from fastapi import APIRouter, Depends, HTTPException

from app.core.auth import require_user
from app.core.errors import internal_error
from app.schemas.evaluate_request import EvaluateRequest
from app.schemas.evaluation import FinalEvaluationResponse
from app.schemas.merge import MergeSampleRequest
from app.services.evaluation_service import evaluate_rules
from app.services.file_loader import load_json_file, load_yaml_file
from app.services.merge_service import merge_inputs
from app.services.pack_loader import load_input_schema, load_pack
from app.services.audit_log import audited
from app.services.evaluation_pipeline import run_evaluation
from app.utils.path_helper import get_sample_input_path, resolve_child_file

router = APIRouter(prefix="/api/v1", tags=["evaluate"])


@router.post("/evaluate-sample", response_model=FinalEvaluationResponse)
def evaluate_sample(payload: MergeSampleRequest):
    try:
        sample_input_path = get_sample_input_path()

        schema = load_input_schema(
            pack_id=payload.pack_id,
            schema_file_name=payload.schema_file_name,
        )
        aws_data = load_json_file(resolve_child_file(sample_input_path, payload.aws_file_name))
        policy_data = load_yaml_file(resolve_child_file(sample_input_path, payload.policy_file_name))

        merged_input = merge_inputs(schema, aws_data, policy_data)
        pack_data = load_pack(pack_id=payload.pack_id)

        return evaluate_rules(merged_input=merged_input, pack_data=pack_data)

    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise internal_error(e, "policy evaluation") from e


@router.post("/evaluate", response_model=FinalEvaluationResponse)
def evaluate(payload: EvaluateRequest, username: str = Depends(require_user)):
    with audited(
        "evaluate.run",
        username,
        pack_id=payload.pack_id,
        cloud_evidence_id=payload.cloud_evidence_id,
    ) as audit:
        try:
            result = run_evaluation(
                pack_id=payload.pack_id,
                aws_data=payload.aws_data,
                policy_data=payload.policy_data,
                schema_file_name=payload.schema_file_name,
                pack_file_name=payload.pack_file_name,
                cloud_evidence_id=payload.cloud_evidence_id,
                owner=username,
            )
        except FileNotFoundError as e:
            raise HTTPException(status_code=404, detail=str(e)) from e
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        except Exception as e:
            raise internal_error(e, "policy evaluation") from e
        audit["final_decision"] = result.get("final_decision")
        triggered = [rule.get("rule_id") for rule in result.get("triggered_rules", [])]
        audit["triggered_rule_count"] = len(triggered)
        audit["triggered_rules"] = triggered  # first 20 are kept
        return result
