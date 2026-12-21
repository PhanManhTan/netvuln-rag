"""Optional local benchmark endpoints backed by the same runner as the CLI."""

from uuid import UUID

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict

from evaluation.benchmarks.network_comparison import describe_dataset, read_run, run_comparison


router = APIRouter(prefix="/benchmark", tags=["benchmark"])


class CompareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dataset_id: str
    case_ids: list[str] | None = None
    baseline_run_id: UUID | None = None


@router.get("/datasets/{dataset_id}/cases")
def get_cases(dataset_id: str) -> dict:
    try:
        return describe_dataset(dataset_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, "Benchmark dataset or snapshot not found") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/compare")
def compare(request: CompareRequest) -> dict:
    try:
        return run_comparison(request.dataset_id, request.case_ids, request.baseline_run_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, "Benchmark dataset, input or baseline run not found") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.get("/runs/{run_id}")
def get_run(run_id: UUID) -> dict:
    try:
        return read_run(run_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, "Benchmark run not found") from exc
