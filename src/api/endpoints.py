from fastapi import APIRouter, Path, HTTPException, Depends
from fastapi_utils.cbv import cbv
from uuid import UUID

from core.utils.account_info import get_account_state
from .dal import VulnerabilityDAL
from .schemas import VulnerabilityDetail

router = APIRouter()


@cbv(router)
class VulnerabilityAPI:
    """
    Vulnerability endpoints – follows same CBV + DAL pattern as LicenseAPI
    """

    def __init__(self, account_state=Depends(get_account_state)):
        self.dal = VulnerabilityDAL(
            schema=account_state.get("account_id")
        )

    @router.get("/{vulnerability_id}", response_model=VulnerabilityDetail)
    async def get_vulnerability_detail(
        self,
        vulnerability_id: UUID = Path(..., description="Vulnerability UUID"),
    ):
        vuln = await self.dal.get_vulnerability(vulnerability_id)
        if not vuln:
            raise HTTPException(status_code=404, detail="Vulnerability not found")

        return {
            **vuln,
            "cvss": [
                {
                    "version": c["version"],
                    "baseScore": c["base_score"],
                    "exploitScore": c["exploit_score"],
                    "impactScore": c["impact_score"],
                    "vector": c["vector"],
                }
                for c in await self.dal.get_cvss(vulnerability_id)
            ],
            "cwes": [{"cweId": c["cwe_id"]} for c in await self.dal.get_cwes(vulnerability_id)],
            "metadata": await self.dal.get_metadata(vulnerability_id),
            "owaspPrr": await self.dal.get_owasp_prr(vulnerability_id),
            "references": [
                {"referenceUrl": r["reference_url"]}
                for r in await self.dal.get_references(vulnerability_id)
            ],
            "versions": [
                {
                    "type": v["type"],
                    "fromVersion": v["from_version"],
                    "toVersion": v["to_version"],
                }
                for v in await self.dal.get_versions(vulnerability_id)
            ],
        }