from fastapi import APIRouter, Path, HTTPException
from fastapi_utils.cbv import cbv
from uuid import UUID

from .dal import VulnerabilityDAL
from .schemas import (
    VulnerabilityDetail,
    VulnerabilityListItem,
    AffectedProject,
)

router = APIRouter()


@cbv(router)
class VulnerabilityAPI:

    def __init__(self):
        self.dal = VulnerabilityDAL()

    # 1️⃣ LIST
    @router.get("/", response_model=list[VulnerabilityListItem])
    async def list_vulnerabilities(self):
        return await self.dal.list_vulnerabilities()

    # 2️⃣ DETAILS
    @router.get("/{vulnerability_id}", response_model=VulnerabilityDetail)
    async def get_vulnerability_detail(
        self,
        vulnerability_id: UUID = Path(...),
    ):
        vuln = await self.dal.get_vulnerability(vulnerability_id)

        if not vuln:
            raise HTTPException(status_code=404, detail="Vulnerability not found")

        return {
            **vuln,
            "cvss": await self.dal.get_cvss(vulnerability_id),
            "cwes": await self.dal.get_cwes(vulnerability_id),
            "metadata": await self.dal.get_metadata(vulnerability_id),
            "owaspPrr": await self.dal.get_owasp_prr(vulnerability_id),
            "references": await self.dal.get_references(vulnerability_id),
            "versions": await self.dal.get_versions(vulnerability_id),
        }

    # 3️⃣ AFFECTED PROJECTS
    @router.get("/{vulnerability_id}/projects", response_model=list[AffectedProject])
    async def get_affected_projects(self, vulnerability_id: UUID):
        return await self.dal.get_affected_projects(vulnerability_id)