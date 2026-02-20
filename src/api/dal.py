from typing import Optional, List
from uuid import UUID

from pypika import Table, PostgreSQLQuery, Parameter
from core.connector.connector_async_postgres import get_connection


class VulnerabilityDAL:
    """
    Data Access Layer for Vulnerability operations.
    Follows the same DAL + tenant schema pattern as LicenseDAL.
    """

    def __init__(self, schema: str):
        self.__schema = schema

        self.__tbl_vuln = Table("vulnerabilities", schema=schema)
        self.__tbl_cvss = Table("cvss_scores", schema=schema)
        self.__tbl_cwe = Table("vulnerability_cwes", schema=schema)
        self.__tbl_metadata = Table("vulnerability_metadata", schema=schema)
        self.__tbl_owasp = Table("vulnerability_owasp_prr", schema=schema)
        self.__tbl_refs = Table("vulnerability_references", schema=schema)
        self.__tbl_versions = Table("vulnerability_versions", schema=schema)

    async def get_vulnerability(self, vuln_id: UUID) -> Optional[dict]:
        conn = await get_connection(self.__schema)

        query = PostgreSQLQuery.from_(self.__tbl_vuln).select(
            self.__tbl_vuln.id,
            self.__tbl_vuln.vuln_id.as_("vulnId"),
            self.__tbl_vuln.source,
            self.__tbl_vuln.title,
            self.__tbl_vuln.subtitle,
            self.__tbl_vuln.description,
            self.__tbl_vuln.detail,
            self.__tbl_vuln.recommendation,
            self.__tbl_vuln.severity,
            self.__tbl_vuln.published,
            self.__tbl_vuln.updated,
            self.__tbl_vuln.created,
        ).where(self.__tbl_vuln.id == Parameter('$1'))

        return await conn.get(query.get_sql(), args=[str(vuln_id)])

    async def _get_all(self, table: Table, columns: list, vuln_id: UUID) -> List[dict]:
        conn = await get_connection(self.__schema)
        query = PostgreSQLQuery.from_(table).select(*columns).where(
            table.vulnerability_id == Parameter('$1')
        )
        return await conn.get_all(query.get_sql(), args=[str(vuln_id)])

    async def get_cvss(self, vuln_id: UUID):
        return await self._get_all(
            self.__tbl_cvss,
            [
                self.__tbl_cvss.version,
                self.__tbl_cvss.base_score,
                self.__tbl_cvss.exploit_score,
                self.__tbl_cvss.impact_score,
                self.__tbl_cvss.vector,
            ],
            vuln_id,
        )

    async def get_cwes(self, vuln_id: UUID):
        return await self._get_all(
            self.__tbl_cwe,
            [self.__tbl_cwe.cwe_id],
            vuln_id,
        )

    async def get_metadata(self, vuln_id: UUID):
        conn = await get_connection(self.__schema)
        query = PostgreSQLQuery.from_(self.__tbl_metadata).select(
            self.__tbl_metadata.credits,
            self.__tbl_metadata.epss_percentile,
            self.__tbl_metadata.epss_score,
        ).where(self.__tbl_metadata.vulnerability_id == Parameter('$1'))

        return await conn.get(query.get_sql(), args=[str(vuln_id)])

    async def get_owasp_prr(self, vuln_id: UUID):
        conn = await get_connection(self.__schema)
        query = PostgreSQLQuery.from_(self.__tbl_owasp).select(
            self.__tbl_owasp.business_impact_score,
            self.__tbl_owasp.likelihood_score,
            self.__tbl_owasp.technical_impact_score,
            self.__tbl_owasp.vector,
        ).where(self.__tbl_owasp.vulnerability_id == Parameter('$1'))

        return await conn.get(query.get_sql(), args=[str(vuln_id)])

    async def get_references(self, vuln_id: UUID):
        return await self._get_all(
            self.__tbl_refs,
            [self.__tbl_refs.reference_url],
            vuln_id,
        )

    async def get_versions(self, vuln_id: UUID):
        return await self._get_all(
            self.__tbl_versions,
            [
                self.__tbl_versions.type,
                self.__tbl_versions.from_version,
                self.__tbl_versions.to_version,
            ],
            vuln_id,
        )